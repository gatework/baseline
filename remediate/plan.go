// Package remediate derives reviewable device changes from reproducible baseline findings.
package remediate

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/rollout"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"
)

// Status describes the handling of an individual repair.
type Status string

// Only Ready actions enter the deployment schedule.
const (
	Ready         Status = "ready"
	Manual        Status = "manual"
	Blocked       Status = "blocked"
	NotApplicable Status = "not_applicable"
)

// Target supplies authorized migration parameters absent from a configuration backup.
// Credentials are immutable version references; plaintext values have no field here.
type Target struct {
	// Subjects replaces the default target for a named VTY range, interface or community line.
	Subjects              map[string]Target `json:"subjects,omitempty"`
	Approved              bool              `json:"approved,omitempty"`
	Hold                  bool              `json:"hold,omitempty"`
	ACL                   string            `json:"acl,omitempty"`
	Domain                string            `json:"domain,omitempty"`
	CredentialRef         string            `json:"credential_ref,omitempty"`
	PreviousCredentialRef string            `json:"previous_credential_ref,omitempty"`
	ServerGroup           string            `json:"server_group,omitempty"`
	ManagementSource      string            `json:"management_source,omitempty"`
	FallbackAccount       string            `json:"fallback_account,omitempty"`
}

// Targets identifies overrides by exact inventory device ID and rule.
type Targets map[string]map[assess.RuleID]Target

// Stage is one ordered native configuration step followed by a named verification.
type Stage struct {
	// ConfigTargets binds effective monitoring endpoint identities for configuration readback.
	ConfigTargets []string         `json:"config_targets,omitempty"`
	Name          string           `json:"name"`
	Commands      []change.Command `json:"commands"`
	Verify        string           `json:"verify"`
	Targets       []string         `json:"targets,omitempty"`
	Rollback      []change.Command `json:"rollback,omitempty"`
}

// Monitoring reports whether the stage verifies NTP or syslog receiver configuration.
func (s Stage) Monitoring() bool { return s.Verify == "ntp_sync" || s.Verify == "syslog_received" }

// ReviewedEndpoints returns the effective identities bound by the plan. Older
// endpoint policies already stored canonical identities in the probe targets.
func (s Stage) ReviewedEndpoints() []string {
	if len(s.ConfigTargets) > 0 {
		return s.ConfigTargets
	}
	for _, target := range s.Targets {
		if !strings.Contains(target, " port=") {
			return nil
		}
	}
	return s.Targets
}

// Action binds a proposed resource change to the checks and source lines that justified it.
type Action struct {
	InputRequired string           `json:"input_required,omitempty"`
	ManualDesign  bool             `json:"manual_design,omitempty"`
	Findings      []FindingBinding `json:"findings,omitempty"`
	Qualification string           `json:"qualification,omitempty"`

	// SourceACL binds the ordered ACL entries that authorized a management change.
	SourceACL evidence.Digest `json:"source_acl,omitempty"`
	// CommunityIndex is the one-based declaration ordinal in the complete reviewed inventory.
	CommunityIndex int `json:"community_index,omitempty"`
	// VerifiedCommunityLine is set only after live credential binding by the executor.
	VerifiedCommunityLine int                      `json:"-"`
	Targets               map[assess.RuleID]Target `json:"targets,omitempty"`
	Resources             []string                 `json:"resources,omitempty"`
	Rules                 []assess.RuleID          `json:"rules,omitempty"`
	Subject               string                   `json:"subject"`
	PortShutdown          bool                     `json:"port_shutdown,omitempty"`
	Port                  string                   `json:"port,omitempty"`
	Lines                 []int                    `json:"lines,omitempty"`
	Requires              []evidence.Dimension     `json:"requires,omitempty"`
	Status                Status                   `json:"status"`
	Reason                string                   `json:"reason,omitempty"`
	Stages                []Stage                  `json:"stages,omitempty"`
}

// DevicePlan binds actions to a particular platform, source and effective policy.
type DevicePlan struct {
	SourceEnvironment string               `json:"source_environment,omitempty"`
	SourceTimeBasis   report.TimeBasis     `json:"source_time_basis,omitempty"`
	SourceOrigin      cache.Source         `json:"source_origin,omitempty"`
	SourceIdentity    cache.IdentityStatus `json:"source_identity,omitempty"`
	CapturedAt        time.Time            `json:"captured_at,omitzero"`
	Snapshot          evidence.Digest      `json:"snapshot_id,omitempty"`
	SaveProcedure     evidence.Digest      `json:"save_procedure,omitempty"`
	// StateDigest covers the extracted configuration independent of volatile banners.
	StateDigest evidence.Digest `json:"state_digest,omitempty"`
	// UnusedTargets counts scoped target parameters for which the run had no matching finding.
	UnusedTargets int                      `json:"unused_targets,omitempty"`
	Device        device.Device            `json:"device"`
	Vendor        string                   `json:"vendor,omitempty"`
	Version       string                   `json:"version,omitempty"`
	SourceDigest  evidence.Digest          `json:"source_digest,omitempty"`
	PolicyDigest  evidence.Digest          `json:"policy_digest"`
	Checks        []assess.RuleID          `json:"checks"`
	Targets       map[assess.RuleID]Target `json:"targets,omitempty"`
	Actions       []Action                 `json:"actions"`
}

// PlanSchema identifies reviewed plans with explicit links between actions and deviations.
const PlanSchema = 5

// Plan is a review artifact. Digest covers the full device set, scripts, targets and waves.
type Plan struct {
	// StandardDigest binds the formal document at issuance, including waivers.
	StandardDigest evidence.Digest `json:"standard_sha256,omitempty"`
	// ReportDigest covers the complete input document, not its bundle manifest.
	ReportDigest     evidence.Digest `json:"report_sha256,omitempty"`
	SelectedFindings []string        `json:"selected_findings,omitempty"`
	// Collections binds the concrete source and peer batches reviewed for this plan.
	Collections []string     `json:"collections,omitempty"`
	SavePolicy  int          `json:"save_policy,omitempty"`
	Schema      int          `json:"schema"`
	Digest      string       `json:"digest"`
	Snapshot    string       `json:"snapshot,omitempty"`
	Environment string       `json:"environment,omitempty"`
	SSHPort     int          `json:"ssh_port,omitempty"`
	Devices     []DevicePlan `json:"devices"`
	Waves       [][]string   `json:"waves"`
}

// RenderInput is fresh, in-memory evidence for a single resource. Params contains
// effective values including declared defaults; credential-valued params are masked.
type RenderInput struct {
	Device  report.Device
	Posture *baseline.Posture
	Rules   []assess.RuleID
	Subject assess.Subject
	Port    *baseline.PortDecision
	Params  map[assess.RuleID]map[string]any
	Targets map[assess.RuleID]Target
	Lines   []int
}

// RenderResult describes the disposition and stages supported by a platform.
type RenderResult struct {
	InputRequired string
	ManualDesign  bool
	Qualification string

	// WiredDomain binds the reviewed port domain, including one inferred from peer access ports.
	WiredDomain string
	SourceACL   evidence.Digest
	Resources   []string
	Status      Status
	Reason      string
	Stages      []Stage
}

// Renderer translates one typed repair into native commands.
type Renderer func(RenderInput) RenderResult

// ErrInvalid indicates a malformed, stale or altered plan artifact.
var ErrInvalid = errors.New("remediate: invalid plan")

// HasStages reports whether the plan contains stages eligible for the requested operation.
func (p Plan) HasStages(includeManual bool) bool {
	for _, d := range p.Devices {
		for _, a := range d.Actions {
			if len(a.Stages) != 0 && (a.Status == Ready || includeManual && a.Status == Manual) {
				return true
			}
		}
	}
	return false
}

// Validate checks integrity, executable stages and exact, nonduplicated wave membership.
func (p Plan) Validate() error {
	sum, err := p.checksum()
	if err != nil || (p.Schema < 1 || p.Schema > PlanSchema) || sum != p.Digest || p.SSHPort < 0 || p.SSHPort > 65535 {
		return fmt.Errorf("%w: schema or digest", ErrInvalid)
	}
	if p.StandardDigest != "" && (p.Schema < 5 || !p.StandardDigest.Valid()) {
		return fmt.Errorf("%w: formal standard digest", ErrInvalid)
	}
	if err := p.validateBindings(); err != nil {
		return err
	}
	at := time.Now()
	seen := map[string]bool{}
	addrs := map[string]bool{}
	for _, d := range p.Devices {
		if _, ok := seen[d.Device.ID]; ok {
			return fmt.Errorf("%w: duplicate device", ErrInvalid)
		}
		if d.StateDigest != "" && !d.StateDigest.Valid() {
			return fmt.Errorf("%w: invalid state digest", ErrInvalid)
		}
		ready, err := d.validateActions()
		if err != nil {
			return err
		}
		if ready {
			if err := d.validateSource(p.Schema, at); err != nil {
				return err
			}
			if d.Device.Validate() != nil || !d.PolicyDigest.Valid() || !d.SourceDigest.Valid() || d.Vendor == "" || addrs[d.Device.Mgmt.String()] {
				return fmt.Errorf("%w: unbound device", ErrInvalid)
			}
			addrs[d.Device.Mgmt.String()] = true
		}
		seen[d.Device.ID] = ready
	}
	want, err := schedule(p.Devices)
	if err != nil || !slices.EqualFunc(p.Waves, want, slices.Equal[[]string]) {
		return fmt.Errorf("%w: wave membership or order", ErrInvalid)
	}
	return nil
}

func (d DevicePlan) validateSource(schema int, at time.Time) error {
	if schema >= 4 && (d.SourceTimeBasis != report.TimeObservation || d.CapturedAt.After(at)) {
		return fmt.Errorf("%w: unverified observation time", ErrInvalid)
	}
	verified := d.SourceOrigin == cache.SourceCollected || d.SourceOrigin == cache.SourceStored && d.Snapshot.Valid()
	if schema >= 3 && (d.SourceIdentity != cache.IdentityMatched || d.CapturedAt.IsZero() || !verified) {
		return fmt.Errorf("%w: unverified source", ErrInvalid)
	}
	return nil
}

// WithPersistence freezes the procedure for each executable device before
// the operator reviews the manifest and its digest.
func (p Plan) WithPersistence(resolve func(DevicePlan) (evidence.Digest, error)) (Plan, error) {
	if err := p.Validate(); err != nil {
		return Plan{}, err
	}
	p.SavePolicy = 1
	p.Devices = slices.Clone(p.Devices)
	for i, d := range p.Devices {
		if !slices.ContainsFunc(d.Actions, func(a Action) bool { return a.Status == Ready && len(a.Stages) > 0 }) {
			continue
		}
		digest, err := resolve(d)
		if err != nil {
			return Plan{}, err
		}
		if !digest.Valid() {
			return Plan{}, ErrInvalid
		}
		p.Devices[i].SaveProcedure = digest
	}
	var err error
	p.Digest, err = p.checksum()
	return p, err
}

// WithStandard freezes the formal document after preview and before publication.
// Rebinding an issued plan requires a new assessment and explicit review.
func (p Plan) WithStandard(standard evidence.Digest) (Plan, error) {
	if err := p.Validate(); err != nil {
		return Plan{}, err
	}
	if p.Schema != PlanSchema || !standard.Valid() || p.StandardDigest != "" || p.SSHPort != 0 {
		return Plan{}, fmt.Errorf("%w: standard binding", ErrInvalid)
	}
	p.StandardDigest = standard
	var err error
	p.Digest, err = p.checksum()
	return p, err
}

// WithSource binds an environment and its optional immutable backup set to
// the already-reviewed actions. This preserves the peer evidence used at planning.
func (p Plan) WithSource(environment, snapshot string, port int) (Plan, error) {
	if err := p.Validate(); err != nil {
		return Plan{}, err
	}
	if snapshot != "" && (!evidence.Digest(snapshot).Valid() || environment == "") {
		return Plan{}, errors.New("remediate: invalid snapshot binding")
	}
	if port < 1 || port > 65535 {
		return Plan{}, errors.New("remediate: invalid SSH port")
	}
	if len(p.SelectedFindings) > 0 && (environment != p.Environment || snapshot != p.Snapshot || p.SSHPort != 0 && p.SSHPort != port) {
		return Plan{}, fmt.Errorf("%w: reviewed source changed", ErrInvalid)
	}
	p.Environment, p.Snapshot, p.SSHPort = environment, snapshot, port
	if err := p.validateBindings(); err != nil {
		return Plan{}, err
	}
	var err error
	p.Digest, err = p.checksum()
	return p, err
}

func (p Plan) checksum() (string, error) {
	p.Digest = ""
	b, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return string(evidence.DigestOf(b)), nil
}

func (d DevicePlan) validateActions() (bool, error) {
	for _, t := range d.Targets {
		if err := t.validate(); err != nil {
			return false, err
		}
	}
	ready := false
	for _, a := range d.Actions {
		if err := a.validate(); err != nil {
			return false, err
		}
		ready = ready || a.Status == Ready
	}
	return ready, nil
}

func (a Action) validate() error {
	if a.VerifiedCommunityLine != 0 {
		return fmt.Errorf("%w: live proof in reviewed action", ErrInvalid)
	}
	switch a.Status {
	case Ready:
		if len(a.Stages) == 0 || len(a.Rules) == 0 || a.Subject == "" {
			return fmt.Errorf("%w: empty action", ErrInvalid)
		}
	case Manual:
	case Blocked, NotApplicable:
		if len(a.Stages) > 0 {
			return fmt.Errorf("%w: ineligible action has commands", ErrInvalid)
		}
	default:
		return fmt.Errorf("%w: action status", ErrInvalid)
	}
	refs := map[string]bool{}
	for _, t := range a.Targets {
		if err := t.validate(); err != nil {
			return err
		}
		refs[t.CredentialRef] = true
		refs[t.PreviousCredentialRef] = true
	}
	for _, s := range a.Stages {
		if s.Name == "" || s.Verify == "" || len(s.Commands) == 0 {
			return fmt.Errorf("%w: incomplete stage", ErrInvalid)
		}
		for _, c := range slices.Concat(s.Commands, s.Rollback) {
			if strings.TrimSpace(c.Text) == "" || strings.IndexFunc(c.Text, unicode.IsControl) >= 0 || !validSecretSlots(c, refs) {
				return fmt.Errorf("%w: invalid command", ErrInvalid)
			}
		}
	}
	return nil
}

const refName = `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}@[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`

var publicName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_@./-]{0,127}$`)
var subjectName = regexp.MustCompile(`^[A-Za-z0-9_][ A-Za-z0-9_@./-]{0,127}$`)
var versionRef = regexp.MustCompile("^" + refName + "$")
var secretSlot = regexp.MustCompile(`\{\{secret:(` + refName + `)\}\}`)

func (t Target) validate() error {
	for _, name := range []string{t.ACL, t.Domain, t.ServerGroup, t.FallbackAccount} {
		if name != "" && !publicName.MatchString(name) {
			return fmt.Errorf("%w: invalid target identifier", ErrInvalid)
		}
	}
	if t.ManagementSource != "" {
		if addr, err := netip.ParseAddr(t.ManagementSource); err != nil || addr.Zone() != "" {
			return fmt.Errorf("%w: invalid management source", ErrInvalid)
		}
	}

	for _, ref := range []string{t.CredentialRef, t.PreviousCredentialRef} {
		if ref != "" && !versionRef.MatchString(ref) {
			return fmt.Errorf("%w: versioned credential reference required", ErrInvalid)
		}
	}
	for subject, sub := range t.Subjects {
		if !subjectName.MatchString(subject) {
			return fmt.Errorf("%w: invalid target subject", ErrInvalid)
		}
		if len(sub.Subjects) != 0 {
			return fmt.Errorf("%w: nested subject targets", ErrInvalid)
		}
		if err := sub.validate(); err != nil {
			return err
		}
	}
	return nil
}

func validSecretSlots(c change.Command, refs map[string]bool) bool {
	matches := secretSlot.FindAllStringSubmatch(c.Text, -1)
	if c.Sensitive != (len(matches) > 0) || strings.Count(c.Text, "{{") != len(matches) || strings.Count(c.Text, "}}") != len(matches) {
		return false
	}
	for _, match := range matches {
		if !refs[match[1]] {
			return false
		}
	}
	return true
}

func schedule(plans []DevicePlan) ([][]string, error) {
	groups := map[string][]device.Device{}
	for _, d := range plans {
		var ids []string
		for _, a := range d.Actions {
			if a.Status != Ready {
				continue
			}
			for _, id := range a.Rules {
				ids = append(ids, string(id))
			}
		}
		if len(ids) == 0 {
			continue
		}
		slices.Sort(ids)
		group := cmp.Or(d.Device.Platform, d.Device.Vendor) + "|" + strings.Join(slices.Compact(ids), ",")
		groups[group] = append(groups[group], d.Device)
	}
	var waves [][]string
	for _, g := range slices.Sorted(maps.Keys(groups)) {
		ws, err := rollout.Schedule(groups[g], rollout.Strategy{
			Canary:    1,
			Partition: func(d device.Device) string { return d.Site + "\x00" + d.Role },
			AntiAffinity: func(d device.Device) string {
				return cmp.Or(d.Labels["ha_group"], d.Labels["redundancy_group"])
			},
		})
		if err != nil {
			return nil, err
		}
		for _, w := range ws {
			var ids []string
			for _, d := range w.Devices {
				ids = append(ids, d.ID)
			}
			waves = append(waves, ids)
		}
	}
	return waves, nil
}
