package deploy

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/journal"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/remediate"
)

// Manual registration has its own operation and outcome, separate from apply.
const (
	ManualRegistration = "register_manual"
	Registered         = "registered"
)

// ManualOnly requires at least one reviewable stage. An action awaiting a
// decision or a script cannot be verified through the deployment journal.
func ManualOnly(p remediate.Plan) bool {
	if len(p.Waves) != 0 || !p.HasStages(true) {
		return false
	}
	for _, d := range p.Devices {
		if d.UnusedTargets != 0 {
			return false
		}
		for _, a := range d.Actions {
			if a.Status != remediate.Manual || len(a.Stages) == 0 || a.InputRequired != "" || a.ManualDesign {
				return false
			}
		}
	}
	return true
}

// VerificationSource accepts prior apply attempts, including interrupted
// writes, and successfully registered manual work. Verification never chains.
func (r *Report) VerificationSource() bool {
	return r.Operation == "apply" || (r.Operation == ManualRegistration &&
		r.Status == Registered && r.Origin == "" && r.Failure == "" &&
		r.Ticket != "" && r.Actor != "" && len(r.Records) == 0)
}

// RegisterManual records the ticket and the selected plan without accepting
// any transport, configuration provider, credential resolver or device hook.
func RegisterManual(ctx context.Context, p remediate.Plan, root, actor, ticket, confirm string) (Report, error) {
	return register(ctx, p, root, actor, ticket, confirm, nil)
}

// ManualSource identifies the publisher separately from the person accepting
// responsibility for a manual change. No local recipient inherits publication rights.
type ManualSource struct {
	Channel  string          `json:"channel"`
	Issuer   evidence.Digest `json:"issuer,omitempty"`
	Request  string          `json:"request_id,omitempty"`
	Standard evidence.Digest `json:"standard_sha256"`
}

// AcceptManual records the operator's explicit acceptance of a private issued plan.
func AcceptManual(ctx context.Context, p remediate.Plan, root, actor, ticket, confirm string, from ManualSource) (Report, error) {
	if !from.Standard.Valid() || p.StandardDigest != from.Standard || (from.Channel != "local" && from.Channel != "operator") ||
		from.Channel == "local" && !from.Issuer.Valid() {
		return Report{}, errors.New("deploy: missing publication origin")
	}
	return register(ctx, p, root, actor, ticket, confirm, &from)
}

func register(ctx context.Context, p remediate.Plan, root, actor, ticket, confirm string, source *ManualSource) (Report, error) {
	var r Report
	if err := p.Validate(); err != nil {
		return r, err
	}
	if p.Schema != remediate.PlanSchema || p.SavePolicy != 1 || !ManualOnly(p) {
		return r, errors.New("deploy: expected a current manual-only plan with reviewable stages")
	}
	if root == "" || actor == "" || operator.ManagedActor(ctx) != "" || p.Digest != confirm ||
		strings.TrimSpace(ticket) == "" || strings.TrimSpace(ticket) == "TICKET_ID" || len(ticket) > 128 || term.SingleLine(ticket) != ticket {
		return r, errors.New("deploy: manual registration requires local confirmation and a ticket")
	}
	files, err := store.Open(root)
	if err != nil {
		return r, err
	}
	ticket = strings.TrimSpace(ticket)
	key := "manual/" + p.Digest + "/" + string(evidence.DigestString(ticket)) + ".json"
	lock, err := files.Lock(ctx, key, 5*time.Second)
	if err != nil {
		return r, err
	}
	defer lock.Close()
	return registerOnce(ctx, files, key, p, Report{Actor: actor, Ticket: ticket, Operation: ManualRegistration, Plan: p.Digest, Source: source})
}

// A durable pointer is written before the registration receipt. A retry after
// interruption completes that same journal attempt rather than starting another.
func registerOnce(ctx context.Context, files *store.Store, key string, p remediate.Plan, r Report) (Report, error) {
	var link registrationLink
	err := files.ReadJSON(ctx, key, 4096, &link)
	switch {
	case errors.Is(err, store.ErrNotFound):
		j, err := journal.StartAttempt(ctx, files.Root(), p.Digest)
		if err != nil {
			return Report{}, err
		}
		link = registrationLink{Run: j.ID, Actor: r.Actor, Plan: r.Plan, Ticket: r.Ticket}
		if err := j.Close(); err != nil {
			return Report{}, err
		}
		if _, err := files.WriteJSONLimit(ctx, key, link, 4096); err != nil {
			return Report{}, err
		}
	case err != nil:
		return Report{}, err
	default:
		prior, err := Show(ctx, files.Root(), link.Run)
		if err != nil {
			return Report{}, err
		}
		if link.Actor != r.Actor || link.Plan != p.Digest || link.Ticket != r.Ticket || prior.Plan != p.Digest || len(prior.Records) != 0 {
			return Report{}, errors.New("deploy: conflicting manual registration")
		}
		if prior.Operation != "" {
			if prior.Operation != ManualRegistration || prior.Actor != r.Actor || prior.Ticket != r.Ticket || !prior.VerificationSource() {
				return Report{}, errors.New("deploy: check prior manual receipt")
			}
			return prior, nil
		}
	}
	r.Run = link.Run
	r.Devices = make(map[string]*DeviceReceipt)
	r.initialize(p)
	return finishReport(ctx, reportPath(files.Root(), r.Run), r, nil, func(ctx context.Context, path string, value any) (store.Receipt, error) {
		return files.WriteJSONLimit(ctx, path, value, store.DefaultLimit)
	})
}

type registrationLink struct {
	Run    string `json:"execution_id"`
	Actor  string `json:"actor"`
	Plan   string `json:"plan"`
	Ticket string `json:"ticket"`
}
