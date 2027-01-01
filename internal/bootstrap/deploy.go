package bootstrap

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"strings"

	ncboot "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/driver"
	"github.com/gatework/net-connector/transport/ssh"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/deploy"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/vendors"
)

// OpenDeploy assembles the write transport using current inventory and strict
// host identity checks. Plan metadata alone never authorizes a connection.
func OpenDeploy(ctx context.Context, c Config, env nboot.Env, envFile string, disabled bool, settings nboot.SSHSettings) (deploy.OpenSession, error) {
	var out deploy.OpenSession
	if c.Inventory == "" {
		return out, errors.New("deploy: current inventory required")
	}
	rules, err := c.namingRules()
	if err != nil {
		return out, err
	}
	targets, err := selected(ctx, c, rules.Classify, device.Selector{})
	if err != nil {
		return out, err
	}
	inv := make(map[string]device.Device, len(targets))
	for _, d := range targets {
		inv[d.ID] = d.Normalize()
	}
	creds, pinned := nboot.PinnedCredentials(ctx)
	if !pinned {
		creds, err = env.LoadCredentials(ctx, c.settingsPath, envFile, env.SkipCredentialDiscovery(disabled))
		if err != nil {
			return out, err
		}
	}
	if err := checkRecording(creds); err != nil {
		return out, err
	}
	dial, err := ncboot.SSH(ssh.Options{HostKeys: ssh.Strict, KnownHosts: settings.KnownHosts, Jump: settings.Jump, Timeout: settings.LoginTimeout, Legacy: settings.Legacy}, settings.ConnectRetries, connector.Options{Logger: c.Logger, Port: settings.Port, Timeout: settings.CommandTimeout}, creds)
	if err != nil {
		return out, err
	}
	readbackPorts(&out, c.Vendors)
	out.Authorize = func(d device.Device) error {
		// Authorization is checked again at each send. Never authorize a
		// replacement device from the inventory snapshot used to open the run.
		current, err := selected(ctx, c, rules.Classify, device.Selector{})
		if err != nil {
			return err
		}
		var known device.Device
		for _, member := range current {
			if member.ID == d.ID {
				known = member.Normalize()
				break
			}
		}
		_, ok := inv[d.ID]
		platform := cmp.Or(d.Platform, d.Vendor)
		if !ok || known.Mgmt != d.Mgmt || known.Name == "" || !strings.EqualFold(known.Name, d.Name) || known.Platform != platform ||
			known.Vendor != d.Vendor || known.Model != d.Model || known.Version != d.Version || known.Site != d.Site || known.Role != d.Role || !maps.Equal(known.Labels, d.Labels) {
			return errors.New("deploy: reviewed device identity or policy scope differs from inventory")
		}
		return nil
	}
	out.Open = func(ctx context.Context, d device.Device, fn func(context.Context, deploy.Session) error) (error, error) {
		if err := out.Authorize(d); err != nil {
			return err, nil
		}
		return dial.Open(ctx, inv[d.ID], func(ctx context.Context, s *connector.Session) error { return fn(ctx, &nativeSession{Session: s}) })
	}
	return out, nil
}

type nativeSession struct {
	*connector.Session
	observed evidence.Digest
	locks    []candidateLocks
}

func (s *nativeSession) Config(ctx context.Context) (string, error) {
	text, err := s.Session.Config(ctx)
	if err == nil {
		s.observed = evidence.DigestString(text)
	}
	return text, err
}

func (s *nativeSession) PreflightStages(ctx context.Context, stages [][]change.Command) error {
	s.locks = nil
	if len(stages) == 0 {
		return s.Preflight(ctx, nil, "", true)
	}
	var locks []candidateLocks
	for _, lines := range stages {
		if s.Driver().Platform() == "palo_alto" {
			if err := s.PreflightSharedCommit(ctx, lines); err != nil {
				return err
			}
			lock, err := preflightLocks(ctx, s.Session, s.Device().Version)
			if err != nil {
				return err
			}
			locks = append(locks, lock)
			continue
		}
		set := connector.ConfigSet{Lines: lines, OnError: connector.StopOnError}
		if err := s.PreflightApply(ctx, set); err != nil {
			return err
		}
	}
	if _, commits := driver.As[driver.Committer](s.Driver()); !commits {
		if err := s.Preflight(ctx, nil, "", true); err != nil {
			return err
		}
	}
	s.locks = locks
	return nil
}

func (s *nativeSession) Apply(ctx context.Context, lines []change.Command) (deploy.Ack, error) {
	var ack deploy.Ack
	if s.Driver().Platform() != "palo_alto" {
		set := connector.ConfigSet{Lines: lines, OnError: connector.StopOnError}
		if err := s.PreflightApply(ctx, set); err != nil {
			return ack, err
		}
		result, err := s.Session.Apply(ctx, set)
		ack = deploy.Ack{Accepted: result.Accepted(), Committed: result.Commit != nil && result.Saved && result.Deadline.IsZero()}
		if result.NeedsReview() || result.Rejected > 0 {
			return ack, errors.Join(err, errors.New("deploy: native stage requires review"))
		}
		return ack, err
	}
	if len(s.locks) == 0 {
		return ack, errors.New("deploy: candidate lock preflight required")
	}
	if err := s.PreflightSharedCommit(ctx, lines); err != nil {
		return ack, err
	}
	lock := s.locks[0]
	s.locks = s.locks[1:]
	err := lock.withCandidate(ctx, s.Session, s.observed, s.Device().Version, func() error {
		rec, err := s.CommitShared(ctx, lines)
		ack.Committed = rec.Evidence == "commit_ok" && rec.Deadline.IsZero() && !rec.AcknowledgedAt.IsZero()
		if !ack.Committed && err == nil {
			return errors.New("deploy: native commit unconfirmed")
		}
		return err
	})
	return ack, err
}

func readbackPorts(out *deploy.OpenSession, aliases map[string]string) {
	registry := vendors.New(aliases)
	out.Fingerprint = readbackFingerprint(registry)
	out.Communities = func(ctx context.Context, d device.Device, text string) ([]baseline.Community, error) {
		x, ok := registry.For(d, text)
		if !ok {
			return nil, errors.New("deploy: unknown platform")
		}
		doc, err := config.Parse(ctx, text, x.Dialect(), parse.Limits{})
		if err != nil {
			return nil, err
		}
		ex, err := x.Extract(ctx, d, doc)
		if err != nil {
			return nil, err
		}
		if !ex.Coverage.Complete(baseline.FacetSNMP) {
			return nil, errors.New("deploy: incomplete community evidence")
		}
		return ex.Posture.SNMP.Communities, nil
	}
}

// ReadbackFingerprint applies the same platform normalization used by a
// deployment when comparing a retained observation with the device readback.
func ReadbackFingerprint(ctx context.Context, d device.Device, text string, aliases map[string]string) (evidence.Digest, error) {
	return readbackFingerprint(vendors.New(aliases))(ctx, d, text)
}

func readbackFingerprint(registry *vendors.Registry) func(context.Context, device.Device, string) (evidence.Digest, error) {
	return func(ctx context.Context, d device.Device, text string) (evidence.Digest, error) {
		x, ok := registry.For(d, text)
		if !ok {
			return "", errors.New("deploy: unknown platform")
		}
		doc, err := config.Parse(ctx, text, x.Dialect(), parse.Limits{})
		if err != nil {
			return "", err
		}
		return remediate.StateFingerprint(ctx, d, doc)
	}
}
