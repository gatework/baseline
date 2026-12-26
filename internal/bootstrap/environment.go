package bootstrap

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"path/filepath"
	"strings"
	"time"

	ncboot "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/net-connector/connector"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/collection"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/inventory"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store/archive"
	"github.com/gatework/netops/store/backup"

	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/report"
)

type networkSource struct {
	environment string
	path        string
	inventory   *device.Inventory
	observe     func(context.Context, device.Device, cache.Mode) (archive.Observation, error)
	mode        cache.Mode
}

func (s *networkSource) Scan(context.Context) ([]workflow.Target, error) {
	devices := s.inventory.All()
	targets := make([]workflow.Target, 0, len(devices))
	for _, d := range devices {
		src := report.Source{Environment: s.environment, Status: backup.StatusAvailable}
		targets = append(targets, workflow.Target{Device: d, Source: src, Read: func(ctx context.Context) (string, report.Source, error) {
			return s.read(ctx, d, s.mode)
		}, ReadArchived: func(ctx context.Context) (string, report.Source, error) {
			return s.read(ctx, d, cache.ModeOffline)
		}})
	}
	return targets, nil
}

func (s *networkSource) read(ctx context.Context, d device.Device, mode cache.Mode) (string, report.Source, error) {
	src := report.Source{Environment: s.environment, Status: backup.StatusAvailable}
	obs, err := s.observe(ctx, d, mode)
	src.Attempt = obs.Attempt
	if obs.Receipt != nil {
		src.Origin = obs.Receipt.Source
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
	source := &networkSource{environment: profile.Name, mode: mode, path: filepath.Join(profile.CacheDir, "configurations")}
	if mode == cache.ModeOffline {
		inv, err := inventory.ReadFile(ctx, profile.Inventory)
		if err != nil {
			return nil, err
		}
		area, err := archive.OpenExisting(source.path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		source.inventory = inv
		source.observe = func(ctx context.Context, d device.Device, _ cache.Mode) (archive.Observation, error) {
			if area == nil {
				return archive.Observation{}, archive.ErrNotFound
			}
			return area.Observe(ctx, d, d.Labels["view"], cache.ModeOffline, profile.ConfigTTL, nil)
		}
	} else {
		configs, err := collection.OpenConfigurations(ctx, env, profile, environmentPort(env, profile))
		if err != nil {
			return nil, err
		}
		source.inventory, source.observe = configs.Inventory(), configs.Read
	}
	naming, err := c.namingRules()
	if err != nil {
		return nil, err
	}
	app, err := buildSource(c, logger, naming, now, source)
	if err != nil {
		return nil, err
	}
	app.Observations = source.observations
	return app, nil
}

func environmentPort(env nboot.Env, profile nboot.Environment) ops.Dialer {
	return &checkedPort{Dialer: ncboot.EnvironmentPort(env, profile, ncboot.WithIdentity(connector.IdentityEnforce)), env: env, profile: profile}
}

// The released connector delegates recording to applications. Fail closed
// when the operator requires an unavailable recorder.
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

type checkedPort struct {
	ops.Dialer
	env     nboot.Env
	profile nboot.Environment
}

func (p *checkedPort) Open(ctx context.Context, d device.Device, fn func(context.Context, ops.Session) error) (error, error) {
	settings, ok := nboot.PinnedCredentials(ctx)
	if !ok {
		var err error
		settings, err = p.env.LoadCredentials(ctx, p.env.ConfigPath(), p.profile.EnvFile, false)
		if err != nil {
			return err, nil
		}
	}
	if err := checkRecording(settings); err != nil {
		return err, nil
	}
	return p.Dialer.Open(ctx, d, fn)
}
