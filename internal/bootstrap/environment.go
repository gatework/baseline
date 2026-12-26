package bootstrap

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/report"
	ncboot "github.com/gatework/net-connector/bootstrap"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/collection"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/inventory"
	"github.com/gatework/netops/store/archive"
	"github.com/gatework/netops/store/backup"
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
		configs, err := collection.OpenConfigurations(ctx, env, profile, ncboot.EnvironmentPort(env, profile))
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
