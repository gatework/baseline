package bootstrap

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	ncboot "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/transport/ssh"
	drivers "github.com/gatework/net-connector/vendors"
	"github.com/gatework/netops/batch"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/collection"
	"github.com/gatework/netops/device"
	ninventory "github.com/gatework/netops/inventory"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/archive"
	"github.com/gatework/netops/store/backup"
	"github.com/gatework/netops/store/environment"

	"github.com/gatework/baseline/internal/inventory"
	"github.com/gatework/baseline/internal/source"
)

// Collection identifies a replayable batch and its unsuccessful targets.
type Collection struct {
	Environment string               `json:"environment,omitempty"`
	ID          string               `json:"collection_id,omitempty"`
	Receipts    []backup.FileReceipt `json:"receipts,omitempty"`
	Path        string               `json:"path"`
	Latest      string               `json:"latest,omitempty"`
	Failed      []string             `json:"failed,omitempty"`
}

// CollectionEvents reports batch creation and device lifecycle to the caller.
type CollectionEvents struct {
	publish  func(context.Context, string) (string, error)
	Batch    func(path string, total int)
	Started  func(device.Device)
	Finished func(device.Device, bool)
}

// Collect wires the SSH running-config reader and builds a new offline check application.
func Collect(ctx context.Context, c Config, env nboot.Env, profile *nboot.Environment, envFile string, disabled bool, sel device.Selector, now time.Time, events CollectionEvents) (*App, Collection, error) {
	if root := env.DataRoot(); root != "" {
		wallStart := time.Now()
		events.publish = func(end context.Context, dir string) (string, error) {
			return environment.PublishBackup(end, root, env.EnvironmentName(profile), "baseline", dir, now, now.Add(time.Since(wallStart)))
		}
	}
	if profile != nil {
		c.Inventory = profile.Inventory
		c.Environment = profile.Name
		configs, err := collection.OpenConfigurations(ctx, env, *profile, environmentPort(env, *profile))
		if err != nil {
			return nil, Collection{}, err
		}
		return collectBatch(ctx, c, sel, now, events, func(ctx context.Context, dev device.Device) (archive.Observation, error) {
			if c.MaxAge > 0 {
				saved, err := configs.Read(ctx, dev, cache.ModeOffline)
				if ctx.Err() != nil {
					return archive.Observation{}, ctx.Err()
				}
				age := now.Sub(saved.RecordedAt)
				if err == nil && saved.Cached && (saved.Attempt == nil || !saved.Attempt.Failed()) && age >= 0 && age <= c.MaxAge {
					return saved, nil
				}
			}
			return configs.Read(ctx, dev, cache.ModeLive)
		})
	}
	if c.Inventory == "" {
		return nil, Collection{}, errors.New("在线采集需要 --inventory 或设置 inventory")
	}
	dial := sync.OnceValues(func() (*connector.Dialer, error) {
		return deviceDialer(ctx, c, env, envFile, disabled, connector.IdentityEnforce)
	})
	c.BackupDir = cmp.Or(c.BackupDir, env.CollectionDir())
	return collect(ctx, c, sel, now, events, func(ctx context.Context, dev device.Device) (string, error) {
		d, err := dial()
		if err != nil {
			return "", err
		}
		var config string
		op, closeErr := d.Open(ctx, dev, func(ctx context.Context, s *connector.Session) error {
			var err error
			config, err = s.Config(ctx)
			return err
		})
		return config, errors.Join(op, closeErr)
	})
}

func selected(ctx context.Context, c Config, classify func(device.Device) device.Device, sel device.Selector) ([]device.Device, error) {
	body, _, err := nboot.ReadFile(ctx, c.Inventory, false)
	if err != nil {
		return nil, err
	}
	devices, err := ninventory.DecodeFile(body)
	if err != nil {
		return nil, err
	}
	for i, d := range devices {
		d.Platform = cmp.Or(d.Platform, d.Vendor)
		devices[i] = classify(d)
	}
	inv, validation := device.New(devices)
	if len(validation.Rejected) > 0 {
		r := validation.Rejected[0]
		return nil, fmt.Errorf("清单第 %d 台设备无效：%s", r.Index+1, r.Reason)
	}
	return inventory.Targets(sel, inv.All())
}

func collect(ctx context.Context, c Config, sel device.Selector, now time.Time, events CollectionEvents, read func(context.Context, device.Device) (string, error)) (*App, Collection, error) {
	var prior *backup.Directory
	var err error
	if c.MaxAge > 0 {
		prior, err = backup.Open(ctx, store.LatestDir(c.BackupDir))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, Collection{}, err
		}
	}
	return collectBatch(ctx, c, sel, now, events, func(ctx context.Context, d device.Device) (archive.Observation, error) {
		text, at, reused, err := prior.Reuse(ctx, d, now, c.MaxAge)
		if ctx.Err() != nil {
			return archive.Observation{}, ctx.Err()
		}
		if err == nil && reused {
			return archive.Observation{Text: text, RecordedAt: at, Cached: true}, nil
		}
		text, err = read(ctx, d)
		return archive.Observation{Text: text, RecordedAt: time.Now().UTC()}, err
	})
}

// EnvironmentCollectionDir isolates the latest batch for each named environment.
func EnvironmentCollectionDir(env nboot.Env, root, name string) string {
	if root == env.ToolDir("") {
		return env.ToolDir(name)
	}
	// Keep the published environment layout for custom collection roots.
	if _, err := environment.Path(root, name); err != nil {
		return ""
	}
	return filepath.Join(root, "environments", name)
}

// batchSource is bound once after policy preflight, before the runner is published.
type batchSource struct{ *source.Dir }

func collectBatch(ctx context.Context, c Config, sel device.Selector, now time.Time, events CollectionEvents, read func(context.Context, device.Device) (archive.Observation, error)) (*App, Collection, error) {
	// Validate the policy and naming rules before opening a device session.
	naming, err := c.namingRules()
	if err != nil {
		return nil, Collection{}, err
	}
	targets, err := selected(ctx, c, naming.Classify, sel)
	if err != nil {
		return nil, Collection{}, err
	}
	// Resolve against the same selected inventory and policy used for replay.
	src := new(batchSource)
	app, err := buildSource(c, slog.New(slog.DiscardHandler), naming, func() time.Time { return now }, src)
	if err != nil {
		return nil, Collection{}, err
	}
	if err := app.Runner.ValidateDevices(ctx, targets); err != nil {
		return nil, Collection{}, err
	}
	files, err := store.NewCollectionBatch(c.BackupDir, now)
	if err != nil {
		return nil, Collection{}, err
	}
	result := Collection{Path: files.Root()}
	if events.Batch != nil {
		events.Batch(result.Path, len(targets))
	}
	src.Dir = source.NewBatch(result.Path, c.Environment, ncboot.CleanConfig)
	app.Observations = src.Observations
	if err = backup.Begin(ctx, files.Store, targets); err != nil {
		return nil, result, err
	}
	if _, err = files.WriteJSON(ctx, source.InventoryFile, targets); err != nil {
		return nil, result, err
	}
	rep, runErr := batch.Run(ctx, targets, batch.Options[backup.FileReceipt]{Workers: c.Workers, Events: batch.Events[backup.FileReceipt]{Started: events.Started, Finished: func(r batch.Result[backup.FileReceipt]) {
		if events.Finished != nil {
			events.Finished(r.Device, r.State == batch.StateSucceeded)
		}
	}}, Task: func(ctx context.Context, d device.Device) (backup.FileReceipt, error) {
		obs, err := read(ctx, d)
		if err != nil {
			return backup.FileReceipt{}, err
		}
		if obs.RefreshError != nil {
			return backup.FileReceipt{}, obs.RefreshError
		}
		if obs.Text == "" || obs.RecordedAt.IsZero() {
			return backup.FileReceipt{}, errors.New("empty running configuration")
		}
		origin := cache.SourceCollected
		if obs.Cached {
			origin = cache.SourceReused
		}
		return backup.Save(ctx, files.Store, d, []byte(obs.Text), obs.RecordedAt, origin)
	}})
	result.record(rep.Results)
	persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	err = backup.Finish(persist, files.Store, result.Receipts)
	if err == nil && events.publish != nil {
		result.ID, err = events.publish(persist, files.Root())
	}
	if err = errors.Join(ctx.Err(), runErr, err); err != nil {
		return nil, result, err
	}
	if len(result.Failed) < len(targets) {
		result.Latest, err = files.Publish(ctx)
		if err != nil {
			return nil, result, err
		}
	}
	return app, result, nil
}

func deviceDialer(ctx context.Context, c Config, env nboot.Env, envFile string, disabled bool, identity connector.IdentityPolicy) (*connector.Dialer, error) {
	creds, err := env.LoadCredentials(ctx, c.settingsPath, envFile, disabled)
	if err != nil {
		return nil, err
	}
	if err := checkRecording(creds); err != nil {
		return nil, err
	}
	tr, err := ssh.New(ssh.Options{HostKeys: ssh.Strict, KnownHosts: c.SSH.KnownHosts})
	if err != nil {
		return nil, err
	}
	return connector.NewDialerFromEnv(connector.Options{Transport: tr, Port: int(c.SSH.Port), Registry: drivers.Builtin(), Identity: identity}, creds)
}

func (result *Collection) record(rows []batch.Result[backup.FileReceipt]) {
	for _, item := range rows {
		r := item.Value
		d := item.Device
		r.Selection = backup.Target(d)
		if item.State != batch.StateSucceeded {
			r.Status = "failed"
			r.Source = cache.SourceUnavailable
			if item.State == batch.StateSkipped {
				r.Status = "skipped"
			}
			if len(item.Codes) > 0 {
				r.Code = string(item.Codes[0])
			}
			result.Failed = append(result.Failed, fmt.Sprintf("%s (%s)", d.Mgmt, cmp.Or(r.Code, "skipped")))
		}
		result.Receipts = append(result.Receipts, r)
	}
}
