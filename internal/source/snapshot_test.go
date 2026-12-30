package source_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/source"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/snapshot"
)

const nxConfig = "show running-config\r\n!Command: show running-config\r\nversion 10.4\r\nhostname LAB-LEAF\r\nfeature ospf\r\nLAB-LEAF#"
const acConfig = "display current-configuration\n#\n version 7\n sysname LAB-AC\n#\nreturn\n<LAB-AC>"

// A strict stand-in for the driver verifies the selection and body passed
// through the port. Its result deliberately differs from the raw capture.
func fixtureCleaner(platform, command string, body []string) (string, error) {
	switch {
	case platform == "cisco_nxos" && command == "show running-config" && strings.Join(body, "\n") == "!Command: show running-config\nversion 10.4\nhostname LAB-LEAF\nfeature ospf":
		return "version 10.4\nhostname LAB-LEAF\nfeature ospf", nil
	case platform == "h3c" && command == "display current-configuration" && strings.Join(body, "\n") == "#\n version 7\n sysname LAB-AC\n#\nreturn":
		return strings.Join(body, "\n"), nil
	default:
		return "", backup.ErrIntegrity
	}
}

func writeCapture(t *testing.T, root, host string, outputs ...capture.Output) string {
	t.Helper()
	dir := filepath.Join(root, host)
	err := snapshot.WriteDir(t.Context(), dir, capture.Capture{Host: netip.MustParseAddr(host), Outputs: outputs})
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestSnapshotCiscoDialectAndConfiguration(t *testing.T) {
	t.Parallel()
	const command, before, prompt = "show running-config", "LAB-LEAF(exec)#", "LAB-LEAF#"
	const nx = "version 10.4\nhostname LAB-LEAF\nfeature ospf"
	const nxHeader = "!Command: show running-config\n"
	const ios = "version 17.9\nhostname LAB-LEAF\ninterface Loopback0\nend"
	const iosMessage = "version 17.9\nhostname LAB-LEAF\nbanner motd ^\n" + nxHeader + "^\nend"
	for _, tc := range []struct{ name, echo, response, config, vendor string }{
		{"NX-OS", command, nxHeader + nx, nx, "nxos"},
		{"NX-OS before-prompt echo", before + command, nxHeader + nx, nx, "nxos"},
		{"NX-OS transcript as payload", command, command + "\n" + nxHeader + nx + "\n" + prompt, command + "\n" + nx + "\n" + prompt, "nxos"},
		{"IOS", command, "Building configuration...\n" + ios, ios, "ios"},
		{"IOS with NX-OS text in a message", command, iosMessage, strings.Replace(iosMessage, nxHeader, "", 1), "ios"},
		{"IOS message without end", command, strings.TrimSuffix(iosMessage, "\nend"), "", "ios"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeCapture(t, root, "192.0.2.1", capture.Output{
				Command: command, Prompt: prompt, Raw: tc.echo + "\n" + tc.response + "\n" + prompt,
				RecordedPrompts: &capture.Prompts{Before: before, After: prompt},
			})
			app, err := bootstrap.Build(bootstrap.Config{Source: root}, nil)
			if err != nil {
				t.Fatal(err)
			}
			rows, err := app.Runner.Extract(t.Context(), device.Selector{})
			if err != nil || len(rows) != 1 {
				t.Fatalf("extract: %d rows, %v", len(rows), err)
			}
			got := rows[0]
			if tc.config == "" {
				if got.Error == "" || got.Source.Status != backup.StatusInvalid || got.Source.Digest != "" {
					t.Fatal("accepted an IOS configuration without its terminator")
				}
				return
			}
			if got.Error != "" || got.Vendor != tc.vendor || got.Device.Platform != "cisco_"+tc.vendor ||
				got.Source.Digest != evidence.DigestString(tc.config) || got.Source.Bytes != int64(len(tc.config)) {
				t.Errorf("got vendor %q, %d bytes, error %q; want %q and the live configuration digest (%d bytes)",
					got.Vendor, got.Source.Bytes, got.Error, tc.vendor, len(tc.config))
			}
		})
	}
}

func TestSnapshotSelection(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	at := time.Date(2025, 5, 4, 3, 2, 1, 0, time.UTC)
	nx := capture.Output{Command: "show running-config", Raw: "LAB-LEAF#" + nxConfig, Prompt: "LAB-LEAF#", RecordedAt: at}
	runtime := capture.Output{Command: "show version", Raw: "runtime", Prompt: "LAB-LEAF#", RecordedAt: at.Add(time.Hour)}
	leaf := writeCapture(t, root, "192.0.2.1", nx, runtime)
	ac := capture.Output{Command: "display current-configuration", Raw: acConfig, Prompt: "<LAB-AC>", RecordedAt: at}
	writeCapture(t, root, "192.0.2.2", ac)
	other := writeCapture(t, root, "192.0.2.3", nx)
	writeCapture(t, root, "192.0.2.4", runtime)
	// Neither the unselected host body nor the selected host's runtime
	// body may be needed for the good configuration to be available.
	for _, p := range []string{filepath.Join(leaf, "02-show-version.txt"), filepath.Join(other, "01-show-running-config.txt")} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	ts, err := source.NewDir(root, fixtureCleaner).Scan(t.Context())
	if err != nil || len(ts.Targets) != 4 {
		t.Fatalf("inventory: %d, %v", len(ts.Targets), err)
	}
	for i, name := range []string{"LAB-LEAF", "LAB-AC"} {
		if ts.Targets[i].Device.Name != name {
			t.Fatalf("target %d: name %q", i, ts.Targets[i].Device.Name)
		}
		body, src, err := ts.Targets[i].Read(t.Context())
		if err != nil || !strings.Contains(body, name) || strings.HasSuffix(body, "\n") || strings.Contains(body, "!Command:") || src.Status != backup.StatusAvailable || !src.CapturedAt.Equal(at) || src.Bytes != int64(len(body)) || src.Digest != evidence.DigestString(body) {
			t.Fatalf("target %d: %s %v", i, src.Status, err)
		}
	}
	if ts.Targets[3].Source.Status != backup.StatusMissing || ts.Targets[3].Read != nil || ts.Targets[3].Device.Name != "LAB-LEAF" {
		t.Fatal("lost runtime-only receipt")
	}
	_, missing, err := ts.Targets[2].Read(t.Context())
	if err == nil || missing.Status != backup.StatusMissing {
		t.Fatal("missing body accepted")
	}
	// A valid replacement after Scan must not be attributed to the old receipt.
	nx.RecordedAt = at.Add(time.Hour)
	writeCapture(t, root, "192.0.2.1", nx)
	_, changed, err := ts.Targets[0].Read(t.Context())
	if err == nil || changed.Status != backup.StatusInvalid {
		t.Fatal("replacement accepted")
	}
}

func TestSnapshotRejectsIncompleteEvidence(t *testing.T) {
	t.Parallel()
	nx := capture.Output{Command: "show running-config", Raw: nxConfig, Prompt: "LAB-LEAF#"}
	ac := capture.Output{Command: "display current-configuration", Raw: acConfig, Prompt: "<LAB-AC>"}
	for _, tc := range []struct {
		name    string
		o       capture.Output
		raw     string
		command string
		failed  bool
		status  backup.Status
	}{
		{"lost NX-OS prompt", nx, strings.TrimSuffix(nxConfig, "LAB-LEAF#"), nx.Command, false, backup.StatusInvalid},
		{"lost Comware trailer", ac, strings.ReplaceAll(acConfig, "return", ""), ac.Command, false, backup.StatusInvalid},
		{"rejected", ac, strings.ReplaceAll(acConfig, "return", "% Unrecognized command\nreturn"), ac.Command, false, backup.StatusInvalid},
		{"failed receipt", nx, nxConfig, nx.Command, true, backup.StatusInvalid},
		{"filtered command", nx, nxConfig, "show running-config | section interface", false, backup.StatusMissing},
		{"runtime only", nx, nxConfig, "show version", false, backup.StatusMissing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			o := tc.o
			o.Raw, o.Command = tc.raw, tc.command
			if tc.failed {
				o.Failure = failure.CodeIncomplete
			}
			writeCapture(t, root, "192.0.2.1", o)
			ts, err := source.NewDir(root, fixtureCleaner).Scan(t.Context())
			if err != nil || len(ts.Targets) != 1 {
				t.Fatalf("scan: %v", err)
			}
			status := ts.Targets[0].Source.Status
			if ts.Targets[0].Read != nil {
				body, src, err := ts.Targets[0].Read(t.Context())
				if body != "" || err == nil {
					t.Fatal("accepted incomplete configuration")
				}
				status = src.Status
			}
			if status != tc.status {
				t.Fatalf("got %s, want %s", status, tc.status)
			}
		})
	}
}

// These guards belong to the fixed transcript: the live device reader
// cannot detect a mislabeled, cut-off, or misattributed capture after the fact.
func TestSnapshotRejectsContradictoryTranscriptBeforeCleaning(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, raw string }{
		{"missing closing prompt", strings.TrimSuffix(nxConfig, "LAB-LEAF#")},
		{"filtered echo", strings.Replace(nxConfig, "show running-config", "show running-config | include hostname", 1)},
		{"different identity", strings.Replace(nxConfig, "hostname LAB-LEAF", "hostname OTHER", 1)},
		{"startup config mislabeled as running", strings.Replace(nxConfig, "show running-config", "LAB-LEAF#show startup-config", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeCapture(t, root, "192.0.2.1", capture.Output{Command: "show running-config", Prompt: "LAB-LEAF#", Raw: tc.raw})
			targets, err := source.NewDir(root, func(string, string, []string) (string, error) {
				t.Fatal("contradictory evidence reached the vendor cleaner")
				return "", nil
			}).Scan(t.Context())
			if err != nil || len(targets.Targets) != 1 {
				t.Fatalf("scan: %v", err)
			}
			text, src, err := targets.Targets[0].Read(t.Context())
			if err == nil || text != "" || src.Status != backup.StatusInvalid {
				t.Fatal("accepted contradictory transcript")
			}
		})
	}
}

func TestSnapshotPreservesBackupSelection(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeCapture(t, root, "192.0.2.2", capture.Output{Command: "show version"})
	plan := map[string]any{"selected": []map[string]string{{"host": "192.0.2.1", "name": "backup", "backup_filename": "missing.txt"}}}
	path := filepath.Join(root, "plan.json")
	for _, empty := range []bool{false, true} {
		if empty {
			plan["selected"] = []string{}
		}
		data, err := json.Marshal(plan)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		ts, err := source.NewDir(root, fixtureCleaner).Scan(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if empty && len(ts.Targets) != 0 || !empty && (len(ts.Targets) != 1 || ts.Targets[0].Source.Status != backup.StatusMissing) {
			t.Fatal("raw inventory overrode backup selection")
		}
	}
}

func TestRuntimeDirectoryWithCompanionUsesCapturedDevice(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeCapture(t, root, "192.0.2.1", capture.Output{Command: "show running-config", Raw: nxConfig, Prompt: "LAB-LEAF#"})
	companion := []byte(`[{"id":"substitute","name":"other","mgmt":"192.0.2.99","platform":"cisco_nxos"}]`)
	if err := os.WriteFile(filepath.Join(root, source.InventoryFile), companion, 0600); err != nil {
		t.Fatal(err)
	}
	rows, err := source.NewDir(root, fixtureCleaner).Scan(t.Context())
	if err != nil || len(rows.Targets) != 1 || rows.Targets[0].Device.Mgmt.String() != "192.0.2.1" || rows.Targets[0].Read == nil {
		t.Fatalf("original runtime membership: %+v, %v", rows, err)
	}
}

func TestPinnedConfigurationRetainsAdverseEvidence(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	d := device.Device{ID: "switch", Name: "sw", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c"}
	inv, _ := device.New([]device.Device{d})
	src, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	at := time.Now().UTC().Add(-time.Minute)
	var ids = map[string]bool{}
	for _, tc := range []struct {
		origin   cache.Source
		identity cache.IdentityStatus
		eligible bool
	}{
		{cache.SourceCollected, "", true},
		{cache.SourceReused, cache.IdentityMatched, false},
		{cache.SourceFallback, cache.IdentityMatched, false},
		{cache.SourceCollected, cache.IdentityUnavailable, false},
	} {
		if err := backup.Begin(ctx, src, inv.All()); err != nil {
			t.Fatal(err)
		}
		row, err := backup.Save(ctx, src, d, []byte("sysname sw"), at, tc.origin)
		if err != nil {
			t.Fatal(err)
		}
		if tc.identity != "" {
			row.SessionIdentity, row.CollectionID = tc.identity, "original-session"
		}
		if err := backup.Finish(ctx, src, []backup.FileReceipt{row}); err != nil {
			t.Fatal(err)
		}
		_, set, err := snapshot.ImportSet(ctx, root, "lab", inv, src.Root(), false)
		if err != nil {
			t.Fatal(err)
		}
		if ids[set.ID] {
			t.Fatal("different evidence reused a snapshot ID")
		}
		ids[set.ID] = true
		set, err = snapshot.OpenSet(ctx, root, set.ID)
		if err != nil {
			t.Fatal(err)
		}
		targets, err := source.NewPinnedSet(set, nil).Scan(ctx)
		if err != nil || len(targets.Targets) != 1 || targets.Targets[0].Read == nil {
			t.Fatalf("missing review: %v", err)
		}
		body, proof, err := targets.Targets[0].Read(ctx)
		if err != nil || body != "sysname sw" || proof.Snapshot != evidence.Digest(set.ID) || proof.VerifiedForClosure() != tc.eligible || !proof.CapturedAt.Equal(at) {
			t.Fatalf("unexpected fixed proof (%s/%s): %+v, %v", tc.origin, tc.identity, proof, err)
		}
	}
}

func TestRuntimeSnapshotRejectsExplicitMismatch(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeCapture(t, root, "192.0.2.1", capture.Output{Command: "display current-configuration", Raw: acConfig, Prompt: "<LAB-AC>", RecordedAt: time.Now().UTC(), Identity: cache.IdentityMismatch})
	rows, err := source.NewDir(root, fixtureCleaner).Scan(t.Context())
	if err != nil || len(rows.Targets) != 1 || rows.Targets[0].Read != nil || rows.Targets[0].Source.Status != backup.StatusConflict || rows.Targets[0].Source.Identity != cache.IdentityMismatch {
		t.Fatalf("mismatched device became readable: %v", err)
	}
}

func TestPinnedTargetUsesCanonicalAddress(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "leaf", Mgmt: netip.MustParseAddr("::ffff:192.0.2.1")}
	set := &snapshot.Set{Manifest: snapshot.Manifest{
		Kind: "configuration", Members: []snapshot.Member{{Device: d, Status: "missing"}},
	}}
	dir := source.NewPinnedSet(set, nil)
	target, err := dir.PinnedTarget(t.Context(), d.Mgmt.Unmap())
	if err != nil || target.Device.ID != d.ID || target.Source.Status != backup.StatusMissing {
		t.Fatalf("mapped target not preserved: %+v %v", target, err)
	}
	if _, err := dir.PinnedTarget(t.Context(), d.Mgmt.Unmap().Next()); err == nil {
		t.Fatal("unrelated address matched")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := dir.PinnedTarget(ctx, d.Mgmt); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}
