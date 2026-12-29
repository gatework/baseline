package bootstrap

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/admission"
	"github.com/gatework/netops/v2/batch"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/archive"
)

func observed(text string) archive.ReadResult {
	return archive.ReadResult{Text: text, ObservedAt: time.Now().UTC(), Identity: cache.IdentityMatched, CollectionID: "session"}
}

func TestCollectAndReplayPartialBatch(t *testing.T) {
	dir := t.TempDir()
	c := Config{Inventory: filepath.Join(dir, "devices.yml"), BackupDir: filepath.Join(dir, "backups"), Workers: 1}
	const inventoryYAML = `defaults: {platform: h3c}
devices:
  - {name: sw1, mgmt: 192.0.2.11, labels: {team: ops}, role: edge}
  - {name: sw2, mgmt: 192.0.2.12, labels: {team: ops}, role: edge}
  - {name: sw3, mgmt: 192.0.2.13}
`
	if err := os.WriteFile(c.Inventory, []byte(inventoryYAML), 0600); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile("../../testdata/backup/LAB1-10-SW01-192.0.2.11.txt")
	if err != nil {
		t.Fatal(err)
	}
	sel, err := device.ParseSelector("label:team=ops")
	if err != nil {
		t.Fatal(err)
	}
	app, result, err := collect(t.Context(), c, sel, time.Now(), CollectionEvents{}, func(_ context.Context, d device.Device) (archive.ReadResult, error) {
		switch d.Name {
		case "sw1":
			return observed(string(body)), nil
		case "sw2":
			return observed("partial data"), errors.New("failed")
		default:
			t.Errorf("unselected device %s", d.Name)
			return archive.ReadResult{}, errors.New("unselected")
		}
	})
	if err != nil || len(result.Failed) != 1 {
		t.Fatalf("collection %+v: %v", result, err)
	}
	if want := filepath.Join(c.BackupDir, "latest"); result.Latest != want {
		t.Fatalf("partial batch published at %q, want %q", result.Latest, want)
	}
	c.Source = result.Latest
	replay, err := Build(c, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []*App{app, replay} {
		selection, err := a.Runner.Select(t.Context(), sel)
		if err != nil {
			t.Fatal(err)
		}
		report, err := a.Runner.CheckSelection(t.Context(), selection, nil, batch.Events[report.Device]{})
		if err != nil || len(report.Devices) != 2 || len(report.Failed()) != 1 || report.Devices[0].Device.Role != "edge" || len(report.Devices[0].Results) == 0 {
			t.Fatalf("invalid check or replay: %v", err)
		}
		observations, err := selection.Observations(t.Context(), report.Devices)
		if err != nil || observations.Counts.Available != 1 || observations.Counts.Missing != 1 {
			t.Fatalf("observations %+v, error %v", observations, err)
		}
	}
	file := filepath.Join(result.Path, "sw1-192.0.2.11.txt")
	info, err := os.Stat(file)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("backup permissions: %v", err)
	}
	saved, err := os.ReadFile(file)
	if err != nil || string(saved) != string(body) {
		t.Fatal("backup differs")
	}
	if _, err := os.Stat(filepath.Join(result.Path, "sw2-192.0.2.12.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial data published")
	}
	if err := os.WriteFile(file, []byte(strings.Repeat("x", len(saved))), 0600); err != nil {
		t.Fatal(err)
	}
	report, err := replay.Runner.Check(t.Context(), sel)
	if err != nil || len(report.Failed()) != 2 {
		t.Fatal("tampered file accepted", err)
	}
}

func TestCollectionFailureAndCancellationKeepLastBatch(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{Inventory: filepath.Join(dir, "devices.yml"), BackupDir: dir, Workers: 1}
	if err := os.WriteFile(cfg.Inventory, []byte("devices: [{name: sw, mgmt: 192.0.2.1, platform: h3c}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	var first string
	for _, outcome := range []string{"complete", "failed", "cancelled"} {
		ctx, cancel := context.WithCancel(t.Context())
		_, result, err := collect(ctx, cfg, device.Selector{}, at, CollectionEvents{}, func(context.Context, device.Device) (archive.ReadResult, error) {
			switch outcome {
			case "complete":
				return observed("sysname sw"), nil
			case "cancelled":
				cancel()
				return archive.ReadResult{}, ctx.Err()
			default:
				return archive.ReadResult{}, errors.New("no reply")
			}
		})
		cancel()
		if outcome == "complete" {
			first = filepath.Base(result.Path)
		} else if result.Latest != "" {
			t.Fatalf("%s published a new latest", outcome)
		}
		if outcome == "cancelled" && !errors.Is(err, context.Canceled) || outcome != "cancelled" && err != nil {
			t.Fatalf("%s: %v", outcome, err)
		}
		if target, err := os.Readlink(filepath.Join(dir, "latest")); err != nil || target != first {
			t.Fatalf("%s: latest = %q, %v", outcome, target, err)
		}
	}
}

func TestConfigReuseRetainsObservationTimeAndRetriesFailedTargets(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	c := Config{Inventory: filepath.Join(root, "devices.yml"), BackupDir: root, Workers: 1}
	if err := os.WriteFile(c.Inventory, []byte("devices: [{name: sw, mgmt: 192.0.2.1, platform: h3c}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	n := 0
	read := func(context.Context, device.Device) (archive.ReadResult, error) {
		n++
		return observed("sysname sw"), nil
	}
	_, first, err := collect(t.Context(), c, device.Selector{}, now, CollectionEvents{}, read)
	if err != nil {
		t.Fatal(err)
	}
	c.MaxAge = time.Hour
	_, next, err := collect(t.Context(), c, device.Selector{}, now.Add(time.Minute), CollectionEvents{}, read)
	if err != nil || n != 1 || len(next.Receipts) != 1 || next.Receipts[0].Source != "reused" || next.Receipts[0].Finished != first.Receipts[0].Finished {
		t.Fatalf("reuse: dials=%d err=%v receipts=%+v", n, err, next.Receipts)
	}
	_, _, err = collect(t.Context(), c, device.Selector{}, now.Add(2*time.Hour), CollectionEvents{}, read)
	if err != nil || n != 2 {
		t.Fatalf("expired evidence: dials=%d err=%v", n, err)
	}
}

func TestCollectionChecksEffectivePolicyBeforeBatch(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	c := Config{Inventory: filepath.Join(home, "targets.yml"), BackupDir: filepath.Join(home, "archive")}
	if err := os.WriteFile(c.Inventory, []byte("devices: [{name: LAB1-SW01, mgmt: 192.0.2.1, platform: h3c}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, doc := range []string{
		"layers: [{name: site, scope: ['site=LAB1'], checks: {ntp.servers: {params: {order: unordered}}}}]",
		"layers: []\ntext_rules: [{dialect: h3c, rules: [{id: unsafe, title: unsafe, forbid: [abc]}]}]",
	} {
		c.Policy.Inline = []byte(doc)
		_, result, err := collect(t.Context(), c, device.Selector{}, time.Now(), CollectionEvents{Batch: func(string, int) { t.Error("created a batch before validation") }}, func(context.Context, device.Device) (archive.ReadResult, error) {
			t.Error("dialed with invalid policy")
			return archive.ReadResult{}, errors.New("unexpected read")
		})
		if err == nil || result.Path != "" {
			t.Fatalf("invalid policy accepted %v", err)
		}
		if _, err := os.Stat(c.BackupDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("created backup directory %v", err)
		}
	}
}

func TestManagedCollectionUsesOneInventoryAndNoCredentialsForVerifiedReuse(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := t.TempDir()
	env := nboot.Env{App: Name, Home: root, Environ: map[string]string{"EXPECT_RECORD": "invalid"}}
	profile := nboot.Environment{Name: "lab", Inventory: filepath.Join(root, "devices.yml"), CacheDir: filepath.Join(root, "cache"), EnvFile: filepath.Join(root, "absent.env"), ConfigTTL: time.Hour}
	if err := os.WriteFile(profile.Inventory, []byte("devices: [{id: sw, name: LAB1-SW01, mgmt: 192.0.2.1, platform: h3c, labels: {view: mgmt}}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Environment: "lab", Inventory: profile.Inventory, BackupDir: filepath.Join(root, "batches"), MaxAge: time.Hour, Workers: 1}
	configs, err := collection.OpenConfigurationsWithOptions(ctx, env, profile, environmentPort(cfg, env, profile), collection.RequireIdentity())
	if err != nil {
		t.Fatal(err)
	}
	d := configs.Inventory().All()[0]
	a, err := archive.Open(filepath.Join(profile.CacheDir, "configurations"))
	if err != nil {
		t.Fatal(err)
	}
	r := observed("sysname LAB1-SW01")
	if _, err := a.ObserveSession(ctx, d, "mgmt", cache.ModeLive, time.Hour, func(context.Context) (archive.ReadResult, error) { return r, nil }); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(profile.Inventory); err != nil {
		t.Fatal(err)
	}
	sel, err := device.ParseSelector("site=LAB1")
	if err != nil {
		t.Fatal(err)
	}
	_, result, err := collectManaged(ctx, cfg, configs, sel, time.Now(), CollectionEvents{})
	if err != nil || len(result.Receipts) != 1 {
		t.Fatalf("batch: %+v, %v", result, err)
	}
	got := result.Receipts[0]
	if got.SessionIdentity != cache.IdentityMatched || got.Source != cache.SourceReused || got.CollectionID != r.CollectionID || !got.Finished.Equal(r.ObservedAt) || got.Identity.Site != "LAB1" || got.Identity.Labels["view"] != "mgmt" || configs.Inventory().All()[0].Site != "" {
		t.Fatalf("identity or projection drift: %+v", got)
	}
}

func TestFailureDoesNotPublishOrRenewEarlierConfiguration(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	cfg := Config{Inventory: filepath.Join(dir, "devices.yml"), BackupDir: dir, Workers: 1}
	if err := os.WriteFile(cfg.Inventory, []byte("devices: [{name: sw, mgmt: 192.0.2.1, platform: h3c}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	attempts := 0
	read := func(context.Context, device.Device) (archive.ReadResult, error) {
		attempts++
		r := observed("sysname sw")
		if attempts == 2 {
			r.Identity = cache.IdentityMismatch
		}
		return r, nil
	}
	for i := range 3 {
		if i == 2 {
			cfg.MaxAge = time.Hour
		}
		_, batch, err := collect(ctx, cfg, device.Selector{}, at.Add(time.Duration(i)*time.Minute), CollectionEvents{}, read)
		if err != nil || len(batch.Receipts) != 1 {
			t.Fatalf("attempt %d: %v", i, err)
		}
		row := batch.Receipts[0]
		if i == 1 {
			if batch.Latest != "" || row.SessionIdentity != cache.IdentityMismatch || len(batch.Failed) != 1 {
				t.Fatalf("mismatched session was not rejected: %+v", row)
			}
			if _, err := os.Stat(filepath.Join(batch.Path, row.File)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("mismatched session retained bytes: %v", err)
			}
		} else if row.Source != cache.SourceCollected || attempts != i+1 {
			t.Fatalf("unexpected reuse after failed batch: %+v", row)
		}
	}
}

func TestManagedPeerReadChecksArchiveWithoutExpandingSelection(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := t.TempDir()
	profile := nboot.Environment{Name: "lab", Inventory: filepath.Join(root, "devices.yml"), CacheDir: filepath.Join(root, "cache"), ConfigTTL: time.Minute}
	if err := os.WriteFile(profile.Inventory, []byte("devices:\n  - {id: a, name: LAB1-SW01, mgmt: 192.0.2.1, platform: h3c}\n  - {id: b, name: LAB1-SW02, mgmt: 192.0.2.2, platform: h3c}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	env := nboot.Env{App: Name, Home: root}
	configs, err := collection.OpenConfigurationsWithOptions(ctx, env, profile, nil, collection.RequireIdentity())
	if err != nil {
		t.Fatal(err)
	}
	st, err := archive.Open(filepath.Join(profile.CacheDir, "configurations"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, d := range configs.Inventory().All() {
		if _, err := st.ObserveSession(ctx, d, "", cache.ModeLive, time.Hour, func(context.Context) (archive.ReadResult, error) {
			r := observed("sysname " + d.Name + "\n")
			r.ObservedAt = now
			return r, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	peers := &networkSource{environment: "lab", inventory: configs.Inventory(), mode: cache.ModeLive, peerTTL: profile.ConfigTTL, now: func() time.Time { return now }, observe: func(ctx context.Context, d device.Device, mode cache.Mode) (archive.Observation, error) {
		if mode != cache.ModeOffline || d.ID != "b" {
			t.Fatalf("peer attempted live or unrelated read %s %v", d.ID, mode)
		}
		return configs.Read(ctx, d, mode)
	}}
	cfg := Config{Environment: "lab", Inventory: profile.Inventory, BackupDir: filepath.Join(root, "batches"), MaxAge: time.Hour, Workers: 1}
	sel, err := device.ParseSelector("id=a")
	if err != nil {
		t.Fatal(err)
	}
	app, col, err := collectManaged(ctx, cfg, configs, sel, now.Add(time.Second), CollectionEvents{peers: peers})
	if err != nil || len(col.Receipts) != 1 || len(col.Targets) != 1 || col.Targets[0].ID != "a" {
		t.Fatalf("bad batch %+v %v", col, err)
	}
	ds, err := app.Runner.Devices(ctx, device.Selector{})
	if err != nil || len(ds) != 1 || ds[0].ID != "a" {
		t.Fatalf("peer became target %v %v", ds, err)
	}
	peer := configs.Inventory().All()[1]
	if body, _, err := peers.readPeer(ctx, peer); err != nil || body == "" {
		t.Fatalf("fresh archive rejected: %v", err)
	}
	now = now.Add(2 * time.Minute)
	if body, _, err := peers.readPeer(ctx, peer); err == nil || body != "" {
		t.Fatal("stale peer permitted")
	}
}

func TestAdmittedBatchUsesResolvedTargets(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	c := Config{Inventory: filepath.Join(root, "devices.yml"), BackupDir: filepath.Join(root, "backups"), Workers: 50}
	if err := os.WriteFile(c.Inventory, []byte("devices: [{name: sw, mgmt: 192.0.2.1, platform: h3c}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	profile := &nboot.Environment{Name: "lab"}
	profile.Paths.Dir = root
	policy, err := profile.ResolveCollection("baseline", 50)
	if err != nil {
		t.Fatal(err)
	}
	events := CollectionEvents{profile: profile, Concurrency: &policy}
	_, result, err := collect(t.Context(), c, device.Selector{}, time.Now(), events, func(ctx context.Context, _ device.Device) (archive.ReadResult, error) {
		state, ok := admission.Current(ctx)
		if !ok || state.Parallel != 1 || state.Module != "baseline" {
			t.Errorf("expected one admitted worker: %+v", state)
		}
		p, err := admission.Acquire(ctx)
		if err != nil {
			return archive.ReadResult{}, err
		}
		defer p.Release()
		p.Ready()
		done := p.CommandSent()
		defer done()
		return observed("sysname sw"), nil
	})
	if err != nil || result.Concurrency == nil || result.Parallel != 1 || result.Concurrency.Parallel != result.Parallel || result.Concurrency.JobID == "" || result.Concurrency.Commands != 1 || result.Concurrency.PeakCommands != 1 || result.Concurrency.PeakSessions != 1 {
		t.Fatalf("batch=%+v error=%v", result, err)
	}
	status, err := admission.Show(t.Context(), profile.Paths.AdmissionDir(), result.Concurrency.JobID)
	if err != nil || status.State != "finished" || status.Active != 0 || status.Parallel != 1 {
		t.Fatalf("job=%+v error=%v", status, err)
	}
}
