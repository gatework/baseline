package cli_test

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/baseline/report"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"
)

func TestArchivedCompanionCannotMoveTheCheckedDevice(t *testing.T) {
	t.Parallel()
	layout := nboot.Env{App: "baseline", Home: t.TempDir()}
	dev := device.Device{ID: "original", Name: "leaf", Site: "west", Vendor: "cisco_nxos", Platform: "cisco_nxos", Mgmt: netip.MustParseAddr("192.0.2.41")}
	batch, err := store.NewCollectionBatch(layout.CollectionDir(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if err := backup.Begin(ctx, batch.Store, []device.Device{dev}); err != nil {
		t.Fatal(err)
	}
	file, err := backup.Save(ctx, batch.Store, dev, []byte("version 10.4\nhostname leaf\n"), time.Now(), cache.SourceCollected)
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Finish(ctx, batch.Store, []backup.FileReceipt{file}); err != nil {
		t.Fatal(err)
	}
	changed := dev
	changed.ID, changed.Site = "substitute", "east"
	if _, err := batch.WriteJSON(ctx, "baseline-devices.json", []device.Device{changed}); err != nil {
		t.Fatal(err)
	}
	if _, err := batch.Publish(ctx); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) []byte {
		t.Helper()
		var out, diag bytes.Buffer
		code := cli.Run(ctx, append([]string{"--no-settings", "--json"}, args...), cli.Env{Home: layout.Home, Stdout: &out, Stderr: &diag})
		if code != cli.ExitIncomplete {
			t.Errorf("exit %d for %v: %s %s", code, args, &out, &diag)
		}
		return out.Bytes()
	}
	for _, selector := range []string{"", "id=original", "site=west"} {
		args := []string{"cache", "status", "--collection"}
		if selector != "" {
			args = append(args, "--select", selector)
		}
		var state struct{ Result backup.Observations }
		if err := json.Unmarshal(run(args...), &state); err != nil || state.Result.Counts.Conflicts != 1 || len(state.Result.Records) != 1 || state.Result.Records[0].Reason != "inventory_identity" {
			t.Errorf("conflict dropped for %q: %+v; %v", selector, state, err)
		}
	}
	var result struct{ Result report.Report }
	if err := json.Unmarshal(run("check", "--select", "id=original", "--check", "ntp.servers"), &result); err != nil || len(result.Result.Devices) != 1 {
		t.Fatalf("checked devices: %+v %v", result, err)
	}
	row := result.Result.Devices[0]
	if row.Device.ID != dev.ID || row.Device.Site != dev.Site || row.Source.Reason != "inventory_identity" || len(row.Results) != 0 {
		t.Fatal(row)
	}
}

func TestSettingsPreviewValidatesReferencedPolicy(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, document, policy string
		exit                   int
	}{
		{"valid-relative", "policy: custom.yml", "layers: []", 0},
		{"invalid-relative", "policy: custom.yml", "invalid_field: rejected-marker", 2},
		{"invalid-inline", "policy: {invalid_field: rejected-marker}", "", 2},
		{"invalid-rule", "policy: {layers: [{name: trial, enable: [unknown.rule]}]}", "", 2},
		{"naming", "naming: {pattern: '['}", "", 2},
		{"missing", "policy: missing.yml", "", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir, home := t.TempDir(), t.TempDir()
			settings := filepath.Join(dir, "candidate.yml")
			for path, body := range map[string]string{settings: tc.document, filepath.Join(dir, "custom.yml"): tc.policy} {
				if err := os.WriteFile(path, []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
			}
			for _, args := range [][]string{{"settings", "validate", settings}, {"settings", "import", "--dry-run", settings}} {
				var out, diag bytes.Buffer
				code := cli.Run(t.Context(), append([]string{"--json"}, args...), cli.Env{Home: home, Stdout: &out, Stderr: &diag})
				var doc struct {
					Issues []struct{ Code, Field, Reason string }
				}
				if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
					t.Fatal(err)
				}
				if tc.exit != 0 {
					field := "policy"
					if tc.name == "naming" {
						field = "naming"
					}
					if len(doc.Issues) != 1 || doc.Issues[0].Code != "invalid_config" || doc.Issues[0].Field != field || doc.Issues[0].Reason != "invalid_value" {
						t.Fatalf("unexpected settings issue: %+v", doc.Issues)
					}
				}
				if code != tc.exit || bytes.Contains(out.Bytes(), []byte("rejected-marker")) || bytes.Contains(diag.Bytes(), []byte("rejected-marker")) {
					t.Errorf("%v: %d %s %s", args, code, &out, &diag)
				}
			}
			installed := nboot.Env{App: "baseline", Home: home}
			if _, err := os.Lstat(installed.ConfigPath()); !os.IsNotExist(err) {
				t.Fatalf("preview changed active settings: %v", err)
			}
		})
	}
}
