package bootstrap

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/gatework/net-connector/profiles"

	ncboot "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/net-connector/driver"
	"github.com/gatework/net-connector/transport/ssh"
	"github.com/gatework/net-connector/vendors"
	"github.com/gatework/netops/v2/batch"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	ninventory "github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/baseline/internal/inventory"
	"github.com/gatework/baseline/internal/source"
	"github.com/gatework/baseline/internal/workflow"
)

// Collection identifies a replayable batch and its unsuccessful targets.
type Collection struct {
	Concurrency *nboot.ResolvedCollection `json:"concurrency,omitempty"`
	Environment string                    `json:"environment,omitempty"`
	ID          string                    `json:"collection_id,omitempty"`
	Receipts    []backup.FileReceipt      `json:"receipts,omitempty"`
	Path        string                    `json:"path,omitempty"`
	Targets     []device.Device           `json:"targets,omitzero"`
	Dimensions  []string                  `json:"dimensions,omitempty"`
	Parallel    int                       `json:"parallel,omitempty"`
	MaxAge      string                    `json:"max_age,omitempty"`
	Publication string                    `json:"publication,omitempty"`
	Assessment  string                    `json:"assessment,omitempty"`
	Export      string                    `json:"export,omitempty"`
	Latest      string                    `json:"latest,omitempty"`
	Failed      []string                  `json:"failed,omitempty"`
}

// CollectionEvents reports batch creation and device lifecycle to the caller.
type CollectionEvents struct {
	profile     *nboot.Environment
	Concurrency *nboot.ResolvedCollection
	// Progress binds the renderer for the lifetime of the admitted batch.
	Progress func(context.Context) func()
	peers    *networkSource
	Preview  bool
	latest   func(context.Context, string, string) (bool, error)
	publish  func(context.Context, string) (string, error)
	Batch    func(path string, total int)
	Started  func(device.Device)
	Finished func(device.Device, bool)
}

// BindCollections separates the public view from immutable attempts.
func (c *Config) BindCollections(paths nboot.ModulePaths) {
	c.BackupDir = paths.Collections()
	c.batchesDir = paths.Batches()
	c.Source = store.LatestDir(c.BackupDir)
}

// Batches is the directory scanned for the newest terminal attempt.
func (c *Config) Batches() string {
	return cmp.Or(c.batchesDir, c.BackupDir)
}

// Collect wires the SSH running-config reader and builds a new offline check application.
func Collect(ctx context.Context, c Config, env nboot.Env, profile *nboot.Environment, envFile string, disabled bool, sel device.Selector, now time.Time, events CollectionEvents) (*App, Collection, error) {
	if env.Managed() {
		c.BindCollections(env.Paths(env.EnvironmentName(profile)))
	}
	if root := env.DatabaseTarget(env.EnvironmentName(profile)); root != "" {
		c.Environment = env.EnvironmentName(profile)
		if env.Managed() {
			name := env.EnvironmentName(profile)
			path, err := environment.Path(root, name)
			if err != nil {
				return nil, Collection{}, err
			}
			events.latest = func(ctx context.Context, id, dir string) (bool, error) {
				return environment.PublishLatest(ctx, path, name, "baseline", id, c.BackupDir, dir)
			}
		}
		wallStart := time.Now()
		events.publish = func(end context.Context, dir string) (string, error) {
			return environment.PublishBackup(profiles.WithVersionDialects(end), root, env.EnvironmentName(profile), "baseline", dir, now, now.Add(time.Since(wallStart)))
		}
	}
	c.NoSettings = disabled || c.NoSettings
	if profile != nil {
		events.profile = profile
		if profile.Paths.Dir != "" {
			policy, err := profile.ResolveCollection("baseline", 0)
			if err != nil {
				return nil, Collection{}, err
			}
			c.MaxAge = policy.ReuseAge(c.MaxAge, false, true)
		}
		c.Environment = profile.Name
		configs, err := collection.OpenConfigurationsWithOptions(ctx, env, *profile, environmentPort(c, env, *profile), collection.RequireIdentity())
		if err != nil {
			return nil, Collection{}, err
		}
		events.peers = &networkSource{environment: profile.Name, mode: cache.ModeOffline, inventory: configs.Inventory(), observe: configs.Read, peerTTL: profile.ConfigTTL, now: func() time.Time { return now }}
		return collectManaged(ctx, c, configs, sel, now, events)
	}
	if c.Inventory == "" {
		return nil, Collection{}, errors.New("在线采集需要 --inventory 或设置 inventory")
	}
	c.BackupDir = cmp.Or(c.BackupDir, env.CollectionDir())
	port := environmentPort(c, env, nboot.Environment{Name: env.EnvironmentName(nil), EnvFile: envFile, SSH: nboot.SSHSettings{
		Port: int(c.SSH.Port), KnownHosts: c.SSH.KnownHosts, HostKeyPolicy: string(ssh.Strict),
	}})
	return collect(ctx, c, sel, now, events, func(ctx context.Context, dev device.Device) (archive.ReadResult, error) {
		var config archive.ReadResult
		op, closeErr := port.Open(ctx, dev, func(ctx context.Context, s ops.Session) error {
			var err error
			config, err = collection.ReadVerified(ctx, dev, s)
			return err
		})
		return config, errors.Join(op, closeErr)
	})
}

// A managed batch selects and dials from the same inventory snapshot. Naming
// may enrich the policy projection, but never chooses the archive identity.
func collectManaged(ctx context.Context, c Config, configs *collection.Configurations, sel device.Selector, now time.Time, events CollectionEvents) (*App, Collection, error) {
	return collectBatch(ctx, c, configs.Inventory(), sel, now, events, func(ctx context.Context, d device.Device) (batchRead, error) {
		member, ok := configs.Inventory().ByAddr(d.Mgmt)
		if !ok {
			return batchRead{}, failure.New(failure.CodeInvalid, "missing inventory member")
		}
		obs, err := configs.ReadWithin(ctx, member, c.MaxAge)
		r := batchRead{Text: obs.Text, ObservedAt: obs.RecordedAt, reused: obs.Cached}
		if proof := obs.Proof(); proof != nil {
			r.Identity, r.CollectionID = proof.Identity, proof.CollectionID
		}
		return r, errors.Join(err, obs.RefreshError)
	})
}

func selected(ctx context.Context, c Config, classify func(device.Device) device.Device, sel device.Selector) ([]device.Device, error) {
	inv, err := ninventory.ReadFile(ctx, c.Inventory)
	if err != nil {
		return nil, err
	}
	return selectDevices(inv, classify, sel, false)
}

func selectDevices(inv *device.Inventory, classify func(device.Device) device.Device, sel device.Selector, managed bool) ([]device.Device, error) {
	devices := inv.All()
	for i, d := range devices {
		if !managed {
			d.Platform = cmp.Or(d.Platform, d.Vendor)
		}
		devices[i] = classify(d)
	}
	targets, err := inventory.Targets(sel, devices)
	if err != nil {
		return nil, err
	}
	for _, d := range targets {
		if d.Platform == "" {
			return nil, fmt.Errorf("设备 %s 缺少 platform", d.Mgmt)
		}
	}
	return targets, nil
}

type batchRead struct {
	archive.ReadResult
	reused bool
}

func collect(ctx context.Context, c Config, sel device.Selector, now time.Time, events CollectionEvents, read func(context.Context, device.Device) (archive.ReadResult, error)) (*App, Collection, error) {
	var prior *backup.Directory
	if c.MaxAge > 0 {
		path, err := backup.LatestAttempt(ctx, c.Batches())
		if err == nil {
			prior, err = backup.Open(ctx, path)
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, Collection{}, err
		}
	}
	return collectBatch(ctx, c, nil, sel, now, events, func(ctx context.Context, d device.Device) (batchRead, error) {
		text, row, reused, err := prior.ReuseVerified(ctx, d, now, c.MaxAge)
		if ctx.Err() != nil {
			return batchRead{}, ctx.Err()
		}
		if err == nil && reused {
			return batchRead{Text: text, ObservedAt: row.CapturedAt, Identity: row.SessionIdentity, CollectionID: row.CollectionID, reused: true}, nil
		}
		r, err := read(ctx, d)
		return batchRead{ReadResult: r}, errors.Join(err, r.CloseErr)
	})
}

// EnvironmentCollectionDir isolates the latest batch for each named environment.
func EnvironmentCollectionDir(env nboot.Env, root, name string) string {
	if env.Managed() {
		return env.Paths(name).Collections()
	}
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
type batchSource struct {
	*source.Dir
	peers *networkSource
}

// Scan retains inventory aliases for the topology rules without widening
// the collection, progress events, report rows, or remediation target list.
func (s *batchSource) Scan(ctx context.Context) (workflow.Scan, error) {
	selected, err := s.Dir.Scan(ctx)
	if err != nil || s.peers == nil {
		return selected, err
	}
	seen := make(map[string]bool, len(selected.Targets))
	for _, t := range selected.Targets {
		seen[t.Device.ID] = true
	}
	peers, err := s.peers.Scan(ctx)
	if err != nil {
		return workflow.Scan{}, err
	}
	for _, t := range peers.Targets {
		if !seen[t.Device.ID] {
			t.PeerOnly, t.Read = true, nil
			selected.Targets = append(selected.Targets, t)
		}
	}
	return selected, nil
}

func collectBatch(ctx context.Context, c Config, inv *device.Inventory, sel device.Selector, now time.Time, events CollectionEvents, read func(context.Context, device.Device) (batchRead, error)) (*App, Collection, error) {
	// Validate the policy and naming rules before opening a device session.
	naming, err := c.namingRules()
	if err != nil {
		return nil, Collection{}, err
	}
	var targets []device.Device
	if inv == nil {
		targets, err = selected(ctx, c, naming.Classify, sel)
	} else {
		targets, err = selectDevices(inv, naming.Classify, sel, true)
	}
	if events.Preview && errors.Is(err, inventory.ErrNoTargets) {
		targets, err = []device.Device{}, nil
	}
	if err != nil {
		return nil, Collection{}, err
	}
	// Resolve against the same selected inventory and policy used for replay.
	src := &batchSource{peers: events.peers}
	app, err := buildSource(ctx, c, c.Logger, naming, func() time.Time { return now }, src)
	if err != nil {
		return nil, Collection{}, err
	}
	if err := app.Runner.ValidateDevices(ctx, targets); err != nil {
		return nil, Collection{}, err
	}
	if err := collection.ValidateTargets(ctx, targets); err != nil {
		return nil, Collection{}, err
	}
	// Use the live connector's plan before creating a batch. Check the original
	// managed member, not the platform suggested by naming or policy rules.
	if err := validateConfigPlans(ctx, inv, targets); err != nil {
		return nil, Collection{}, err
	}
	if events.Concurrency != nil {
		events.Concurrency.Limit(len(targets), "targets")
		c.Workers = events.Concurrency.Parallel
	}
	result := Collection{Environment: c.Environment, Targets: targets, Dimensions: []string{"configuration"}, Parallel: c.Workers, MaxAge: c.MaxAge.String(), Concurrency: events.Concurrency}
	if events.Preview {
		return nil, result, nil
	}
	ctx, finish, err := nboot.BeginRefresh(ctx, events.profile, "baseline", c.Workers, c.MaxAge > 0)
	if err != nil {
		return nil, result, err
	}
	defer finish()
	defer result.Concurrency.Observe(ctx)
	return runCollection(ctx, c, now, events, read, app, src, result)
}

func runCollection(ctx context.Context, c Config, now time.Time, events CollectionEvents, read func(context.Context, device.Device) (batchRead, error), app *App, src *batchSource, result Collection) (*App, Collection, error) {
	targets := result.Targets
	files, err := store.NewCollectionBatch(c.Batches(), now)
	if err != nil {
		return nil, result, err
	}
	result.Path = files.Root()
	if events.Progress != nil {
		closeProgress := events.Progress(ctx)
		defer closeProgress()
	}
	if events.Batch != nil {
		events.Batch(result.Path, len(targets))
	}
	src.Dir = source.NewCollectedBatch(result.Path, c.Environment, ncboot.CleanConfig)
	if err = backup.Begin(ctx, files.Store, targets); err != nil {
		return nil, result, err
	}
	if _, err = files.WriteJSONLimit(ctx, source.InventoryFile, targets, store.DefaultLimit); err != nil {
		return nil, result, err
	}
	rep, runErr := batch.Run(ctx, targets, batch.Options[backup.FileReceipt]{Workers: c.Workers, Events: batch.Events[backup.FileReceipt]{Started: events.Started, Finished: func(r batch.Result[backup.FileReceipt]) {
		if events.Finished != nil {
			events.Finished(r.Device, r.State == batch.StateSucceeded)
		}
	}}, Task: func(ctx context.Context, d device.Device) (backup.FileReceipt, error) {
		obs, err := read(ctx, d)
		done := batch.Persisting(ctx)
		defer done()
		return obs.save(ctx, files.Store, d, err)
	}})
	result.record(rep.Results)
	persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	err = backup.Finish(persist, files.Store, result.Receipts)
	if err == nil && events.publish != nil {
		result.ID, err = events.publish(persist, files.Root())
		if result.ID != "" {
			result.Publication = "committed"
		}
	}
	if err = errors.Join(ctx.Err(), runErr, err); err != nil {
		return nil, result, err
	}
	if len(result.Failed) < len(targets) {
		if err := result.advanceLatest(ctx, c, events, files); err != nil {
			result.Publication = "view_failed"
			return nil, result, err
		}
	}
	return app, result, nil
}

func (c *Config) publishLatest(ctx context.Context, files *store.CollectionBatch) (string, error) {
	if c.batchesDir == "" {
		return files.Publish(ctx)
	}
	if err := store.PublishBatchLink(ctx, c.BackupDir, "latest", files.Root()); err != nil {
		return "", err
	}
	latest := store.LatestDir(c.BackupDir)
	rel, err := os.Readlink(latest)
	if err != nil {
		return "", err
	}
	if filepath.Join(c.BackupDir, rel) != files.Root() {
		// A newer completed attempt already owns the view.
		return "", nil
	}
	return latest, nil
}

func (obs batchRead) save(ctx context.Context, files *store.Store, d device.Device, err error) (backup.FileReceipt, error) {
	row := backup.FileReceipt{SessionIdentity: obs.Identity, CollectionID: obs.CollectionID}
	if err != nil {
		return row, err
	}
	switch {
	case obs.Identity == cache.IdentityMismatch:
		return row, failure.New(failure.CodeDrifted, "running configuration").Because("identity_mismatch")
	case obs.Identity != cache.IdentityMatched || obs.CollectionID == "":
		return row, failure.New(failure.CodeIncomplete, "running configuration").Because("identity_unavailable")
	case obs.Text == "" || obs.ObservedAt.IsZero():
		return row, failure.New(failure.CodeIncomplete, "empty running configuration")
	}
	origin := cache.SourceCollected
	if obs.reused {
		origin = cache.SourceReused
	}
	saved, err := backup.Save(ctx, files, d, []byte(obs.Text), obs.ObservedAt, origin)
	saved.SessionIdentity, saved.CollectionID = row.SessionIdentity, row.CollectionID
	return saved, err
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

func (result *Collection) advanceLatest(ctx context.Context, c Config, events CollectionEvents, files *store.CollectionBatch) error {
	if events.latest != nil && result.ID != "" {
		latest, err := events.latest(ctx, result.ID, files.Root())
		if latest {
			result.Latest = store.LatestDir(c.BackupDir)
		}
		return err
	}
	latest, err := c.publishLatest(ctx, files)
	result.Latest = latest
	return err
}

func validateConfigPlans(ctx context.Context, inv *device.Inventory, targets []device.Device) error {
	registry := vendors.Builtin()
	checked := make(map[string]bool)
	for _, target := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if inv != nil {
			member, ok := inv.ByAddr(target.Mgmt)
			if !ok {
				return failure.New(failure.CodeInvalid, "missing inventory member")
			}
			target = member
		}
		if checked[target.Platform] {
			continue
		}
		drv, err := registry.Lookup(target.Platform)
		if err == nil {
			_, err = driver.ReadConfigPlan(drv)
		}
		if err != nil {
			return failure.Wrap(failure.CodeUnsupported, "running configuration", err)
		}
		checked[target.Platform] = true
	}
	return nil
}
