package bootstrap

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/report"
	ncboot "github.com/gatework/net-connector/bootstrap"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/store/archive"
	"github.com/gatework/netops/store/backup"
)

type networkSource struct {
	environment string
	configs     *ncboot.Configurations
	mode        cache.Mode
}

func (s *networkSource) Scan(context.Context) ([]workflow.Target, error) {
	devices := s.configs.Inventory.All()
	targets := make([]workflow.Target, 0, len(devices))
	for _, d := range devices {
		src := report.Source{Environment: s.environment, Status: backup.StatusAvailable}
		targets = append(targets, workflow.Target{Device: d, Source: src, Read: func(ctx context.Context) (string, report.Source, error) {
			src := src
			obs, err := s.configs.Read(ctx, d, s.mode)
			src.Attempt = obs.Attempt
			if obs.Receipt != nil {
				src.Origin = obs.Receipt.Source
			}
			if err != nil && obs.Text == "" {
				src.Origin, src.Status, src.Reason = cache.SourceUnavailable, backup.StatusMissing, string(failure.Primary(err))
				if errors.Is(err, archive.ErrNotFound) {
					src.Reason = "configuration_missing"
				} else if s.mode == cache.ModeOffline {
					src.Status = backup.StatusInvalid
				}
				return "", src, err
			}
			src.Digest, src.CapturedAt, src.Cached, src.Bytes = obs.Digest, obs.RecordedAt, obs.Cached, int64(len(obs.Text))
			if readErr := errors.Join(err, obs.RefreshError); readErr != nil {
				src.Reason = string(failure.Primary(readErr))
			}
			return obs.Text, src, nil
		}})
	}
	return targets, nil
}

// BuildEnvironment wires the shared inventory and configuration archive into
// the same baseline runner used for backup directories.
func BuildEnvironment(ctx context.Context, c Config, env nboot.Env, name, envFile string, mode cache.Mode, logger *slog.Logger, now func() time.Time) (*App, error) {
	profile, err := env.ReadEnvironment(ctx, name, c.Environment)
	if err != nil {
		return nil, err
	}
	if profile == nil {
		return nil, fmt.Errorf("baseline: no configured environment")
	}
	profile.EnvFile = cmp.Or(envFile, profile.EnvFile)
	configs, err := ncboot.OpenConfigurations(ctx, env, *profile)
	if err != nil {
		return nil, err
	}
	return buildSource(c, logger, now, &networkSource{environment: profile.Name, configs: configs, mode: mode})
}
