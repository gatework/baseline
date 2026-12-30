package bootstrap

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	ncboot "github.com/gatework/net-connector/bootstrap"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/recording"

	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/report"
)

// ServiceLimits bounds connections and output at the process boundary.
type ServiceLimits = ncboot.ServiceLimits

// LocalCollection binds limits after resolving the foreground collection width.
func LocalCollection(ctx context.Context, workers int) (context.Context, error) {
	return ncboot.LocalCollection(ctx, workers)
}

type networkSource struct {
	view        workflow.ReadView
	environment string
	path        string
	inventory   *device.Inventory
	observe     func(context.Context, device.Device, cache.Mode) (archive.Observation, error)
	mode        cache.Mode
	peerTTL     time.Duration
	now         func() time.Time
}

func (s *networkSource) Scan(context.Context) (workflow.Scan, error) {
	devices := s.inventory.All()
	targets := make([]workflow.Target, 0, len(devices))
	for _, d := range devices {
		src := report.Source{Environment: s.environment, Status: backup.StatusAvailable}
		targets = append(targets, workflow.Target{Device: d, Source: src, Read: func(ctx context.Context) (string, report.Source, error) {
			return s.read(ctx, d, s.mode)
		}, ReadArchived: func(ctx context.Context) (string, report.Source, error) {
			return s.readPeer(ctx, d)
		}})
	}
	return workflow.Scan{Targets: targets, Observations: s.observations, WithReadView: s.view}, nil
}

func (s *networkSource) read(ctx context.Context, d device.Device, mode cache.Mode) (string, report.Source, error) {
	obs, err := s.observe(ctx, d, mode)
	return s.fromObservation(mode, obs, err)
}

// readPeer never dials. Reading a historical body for display is less
// restrictive than using it implicitly to exempt an interface from a rule.
func (s *networkSource) readPeer(ctx context.Context, d device.Device) (string, report.Source, error) {
	obs, err := s.observe(ctx, d, cache.ModeOffline)
	if err == nil && (s.now == nil || !obs.Reusable(s.now(), s.peerTTL)) {
		return "", report.Source{Environment: s.environment, Status: backup.StatusMissing, Reason: "peer_evidence_unavailable"}, failure.New(failure.CodeIncomplete, "archived peer")
	}
	return s.fromObservation(cache.ModeOffline, obs, err)
}

func (s *networkSource) fromObservation(mode cache.Mode, obs archive.Observation, err error) (string, report.Source, error) {
	src := report.Source{Environment: s.environment, Status: backup.StatusAvailable}
	src.BatchID = obs.BatchID
	if proof := obs.Proof(); proof != nil && proof.Failure == "" && proof.Digest == obs.Digest && proof.ObservedAt.Equal(obs.RecordedAt) {
		src.TimeBasis = report.TimeObservation
	}
	if mode == cache.ModeOffline && obs.Cached && !obs.RecordedAt.IsZero() && s.now != nil {
		age := s.now().Sub(obs.RecordedAt)
		src.Stale = age < 0 || age > s.peerTTL
	}
	src.Attempt = cache.StatusForReport(obs.Attempt)
	if obs.Receipt != nil {
		src.Origin, src.Identity = obs.Receipt.Source, obs.Receipt.Identity
	}
	if failure.Reason(err) == "identity_mismatch" {
		src.Identity = cache.IdentityMismatch
	}
	if src.Identity == cache.IdentityMismatch {
		src.Origin, src.Status, src.Reason = cache.SourceUnavailable, backup.StatusConflict, "identity_mismatch"
		return "", src, errors.Join(err, failure.New(failure.CodeDrifted, "configuration identity"))
	}
	if src.Identity == cache.IdentityUnavailable && (err == nil || failure.Primary(err) == failure.CodeIncomplete) {
		src.Origin, src.Status, src.Reason = cache.SourceUnavailable, backup.StatusMissing, "identity_unavailable"
		return "", src, errors.Join(err, failure.New(failure.CodeIncomplete, "configuration identity"))
	}
	if err != nil && obs.Text == "" {
		src.Origin, src.Status, src.Reason = cache.SourceUnavailable, backup.StatusMissing, string(failure.Primary(err))
		if errors.Is(err, archive.ErrNotFound) {
			src.Reason = "configuration_missing"
		} else if mode == cache.ModeOffline {
			src.Status = backup.StatusInvalid
		}
		return "", src, err
	}
	src.Digest, src.CapturedAt, src.Cached, src.Bytes = obs.Digest, obs.RecordedAt, obs.Cached, int64(len(obs.Text))
	if readErr := errors.Join(err, obs.RefreshError); readErr != nil {
		src.Reason = string(failure.Primary(readErr))
	}
	return obs.Text, src, nil
}

// observations uses the bytes already inspected by a check. A status request
// has no checked rows and verifies only the selected archived configurations.
func (s *networkSource) observations(ctx context.Context, selected []device.Device, checked []report.Device) (backup.Observations, error) {
	out := backup.Observations{Path: s.path, Records: []backup.Record{}}
	if checked == nil {
		if selected == nil {
			selected = s.inventory.All()
		}
		for _, d := range selected {
			_, src, _ := s.read(ctx, d, cache.ModeOffline)
			if err := ctx.Err(); err != nil {
				return out, err
			}
			checked = append(checked, report.Device{Device: d, Source: src})
		}
	}
	return report.Observations(s.path, checked), nil
}

// BuildEnvironment wires the shared inventory and configuration archive into
// the same baseline runner used for backup directories.
func BuildEnvironment(ctx context.Context, c Config, env nboot.Env, profile nboot.Environment, mode cache.Mode, logger *slog.Logger, now func() time.Time) (*App, error) {
	source := &networkSource{environment: profile.Name, mode: mode, path: env.EnvironmentDir(profile.Name), peerTTL: profile.ConfigTTL, now: now}
	var port ops.Dialer
	if mode != cache.ModeOffline {
		c.Logger = logger
		port = environmentPort(c, env, profile)
	}
	configs, err := collection.OpenConfigurationsWithOptions(ctx, env, profile, port, collection.RequireIdentity())
	if err != nil {
		return nil, err
	}
	source.inventory, source.observe = configs.Inventory(), configs.Read
	if mode == cache.ModeOffline {
		source.view = configs.WithOfflineView
	}
	naming, err := c.namingRules()
	if err != nil {
		return nil, err
	}
	return buildSource(ctx, c, logger, naming, now, source)
}

func environmentPort(c Config, env nboot.Env, profile nboot.Environment) ops.Dialer {
	target := recording.Target{Root: env.DataRoot(), Home: env.Home, Module: Name, Environment: profile.Name}
	return ncboot.EnvironmentPort(env, profile, ncboot.WithLogger(c.Logger),
		ncboot.WithCredentialSettings(c.settingsPath, env.SkipCredentialDiscovery(c.NoSettings)), ncboot.WithRecorderProvider(target.Recorder))
}

// Deployments retain only native receipts, even when normal inspection
// sessions use an application recorder.
func checkRecording(settings map[string]string) error {
	for _, key := range []string{"EXPECT_RECORD_REQUIRED", "EXPECT_RECORD"} {
		switch strings.ToLower(strings.TrimSpace(settings[key])) {
		case "", "0", "off", "false", "no":
		default:
			return errors.New("baseline: session recording requested but unavailable")
		}
	}
	return nil
}
