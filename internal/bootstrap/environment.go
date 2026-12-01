package bootstrap

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"sync"

	ncboot "github.com/gatework/net-connector/bootstrap"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/store/archive"
	"github.com/gatework/netops/store/backup"
)

type networkSource struct {
	configs  *ncboot.Configurations
	mode     cache.Mode
	mu       sync.Mutex
	observed map[string]ConfigurationEvidence
}

// ConfigurationEvidence records the configuration used for one device check.
type ConfigurationEvidence struct {
	archive.Observation
	Failure failure.Code `json:"failure,omitempty"`
}

func (s *networkSource) Devices(context.Context) ([]device.Device, error) {
	return s.configs.Inventory.All(), nil
}
func (s *networkSource) Config(ctx context.Context, d device.Device) (string, error) {
	obs, err := s.configs.Read(ctx, d, s.mode)
	row := ConfigurationEvidence{Observation: obs}
	row.Text = ""
	if err != nil {
		row.Failure = failure.Primary(err)
	} else if obs.RefreshError != nil {
		row.Failure = failure.Primary(obs.RefreshError)
	}
	s.mu.Lock()
	s.observed[d.ID] = row
	s.mu.Unlock()
	return obs.Text, err
}
func (s *networkSource) Counts() backup.Counts {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out backup.Counts
	for _, v := range s.observed {
		if v.Digest.Valid() {
			out.Add(backup.StatusAvailable)
		} else {
			out.Add(backup.StatusMissing)
		}
	}
	return out
}

// BuildEnvironment wires the shared inventory and configuration archive into
// the same baseline runner used for backup directories.
func BuildEnvironment(ctx context.Context, c Config, env nboot.Env, name, envFile string, mode cache.Mode, logger *slog.Logger) (*App, error) {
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
	s := &networkSource{configs: configs, mode: mode, observed: map[string]ConfigurationEvidence{}}
	app, err := buildSource(c, logger, s)
	if err == nil {
		app.Evidence = s.observed
	}
	return app, err
}
