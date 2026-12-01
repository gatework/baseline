package bootstrap

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"

	"time"

	"github.com/gatework/expect/record"
	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/transport/ssh"
	drivers "github.com/gatework/net-connector/vendors"
	"github.com/gatework/netops/batch"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/device"
	ninventory "github.com/gatework/netops/inventory"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/backup"

	"github.com/gatework/baseline/internal/inventory"
	"github.com/gatework/baseline/internal/source"
)

// Collection identifies a replayable batch and its unsuccessful targets.
type Collection struct {
	Receipts []backup.FileReceipt `json:"receipts,omitempty"`
	Path     string               `json:"path"`
	Latest   string               `json:"latest,omitempty"`
	Failed   []string             `json:"failed,omitempty"`
}

// CollectionEvents reports batch creation and device lifecycle to the caller.
type CollectionEvents struct {
	Batch    func(path string, total int)
	Started  func(device.Device)
	Finished func(device.Device, bool)
}

// Collect wires the SSH running-config reader and builds a new offline check application.
func Collect(ctx context.Context, c Config, env nboot.Env, envFile string, disabled bool, sel device.Selector, now time.Time, events CollectionEvents) (*App, Collection, error) {
	if c.Inventory == "" {
		return nil, Collection{}, errors.New("在线采集需要 --inventory 或设置 inventory")
	}
	creds, err := env.LoadCredentials(ctx, c.settingsPath, envFile, disabled)
	if err != nil {
		return nil, Collection{}, err
	}
	tr, err := ssh.New(ssh.Options{HostKeys: ssh.Strict, KnownHosts: c.SSH.KnownHosts})
	if err != nil {
		return nil, Collection{}, err
	}
	d, err := connector.NewDialerFromEnv(connector.Options{Transport: tr, Port: int(c.SSH.Port), Registry: drivers.Builtin(), Recorder: record.Disabled()}, creds)
	if err != nil {
		return nil, Collection{}, err
	}
	c.BackupDir = cmp.Or(c.BackupDir, env.CollectionDir())
	return collect(ctx, c, sel, now, events, func(ctx context.Context, dev device.Device) (string, error) {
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
	// Validate the policy and naming rules before opening a device session.
	naming, err := c.namingRules()
	if err != nil {
		return nil, Collection{}, err
	}
	targets, err := selected(ctx, c, naming.Classify, sel)
	if err != nil {
		return nil, Collection{}, err
	}
	var prior *backup.Directory
	if c.MaxAge > 0 {
		prior, err = backup.Open(ctx, store.LatestDir(c.BackupDir))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, Collection{}, err
		}
	}
	files, err := store.NewCollectionBatch(c.BackupDir, now)
	if err != nil {
		return nil, Collection{}, err
	}
	result := Collection{Path: files.Root()}
	if events.Batch != nil {
		events.Batch(result.Path, len(targets))
	}
	c.Source = result.Path
	app, err := build(c, slog.New(slog.DiscardHandler), naming, func() time.Time { return now })
	if err != nil {
		return nil, result, err
	}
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
		return acquireConfig(ctx, d, prior, files.Store, now, c.MaxAge, read)
	}})
	for _, item := range rep.Results {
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
	err = backup.Finish(context.WithoutCancel(ctx), files.Store, result.Receipts)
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

func acquireConfig(ctx context.Context, d device.Device, prior *backup.Directory, files *store.Store, now time.Time, maxAge time.Duration, read func(context.Context, device.Device) (string, error)) (backup.FileReceipt, error) {
	text, at, reused, err := prior.Reuse(ctx, d, now, maxAge)
	if ctx.Err() != nil {
		return backup.FileReceipt{}, ctx.Err()
	}
	origin := cache.SourceReused
	if !reused || err != nil {
		text, err = read(ctx, d)
		at = time.Now().UTC()
		origin = cache.SourceCollected
	}
	if err != nil {
		return backup.FileReceipt{}, err
	}
	if len(text) == 0 {
		return backup.FileReceipt{}, errors.New("empty running configuration")
	}
	return backup.Save(ctx, files, d, []byte(text), at, origin)
}
