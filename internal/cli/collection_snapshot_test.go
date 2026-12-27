package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/baseline/report"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/snapshot"
)

func TestCollectionStatusReadsFixedSnapshot(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	addr := netip.MustParseAddr("192.0.2.197")
	record := capture.Output{Command: "show running-config", Prompt: "LAB-LEAF#", Raw: "show running-config\n!Command: show running-config\nversion 10.4\nhostname LAB-LEAF\nfeature ospf\nLAB-LEAF#"}
	if err := snapshot.WriteDir(t.Context(), filepath.Join(root, addr.String()), capture.Capture{Host: addr, Outputs: []capture.Output{record}}); err != nil {
		t.Fatal(err)
	}
	for _, flags := range [][]string{nil, {"--select", addr.String()}} {
		args := append([]string{"cache", "status", "--collection", fixtureBackup, root, "--json"}, flags...)
		code, body, msg := runStreams(t, args...)
		var out struct{ Result backup.Observations }
		if err := json.Unmarshal([]byte(body), &out); err != nil || code != cli.ExitOK || out.Result.Counts.Available != 1 || len(out.Result.Records) != 1 || out.Result.Records[0].Digest == "" {
			t.Fatalf("status %d %+v %v %s", code, out.Result.Counts, err, msg)
		}
	}
}

func TestPinnedMembershipAndExitCodes(t *testing.T) {
	t.Parallel()
	home, src := t.TempDir(), t.TempDir()
	shared := nboot.Env{Home: home, App: "baseline", Environ: map[string]string{"GATEWORK_CONFIG_HOME": filepath.Join(home, "etc"), "GATEWORK_DATA_HOME": filepath.Join(home, "var")}}
	conf := filepath.Join(shared.ConfigDir(), "environments")
	if err := os.MkdirAll(conf, 0700); err != nil {
		t.Fatal(err)
	}
	for n, body := range map[string]string{"lab.yml": "inventory: devices.yml\n", "devices.yml": "devices:\n  - {id: measured, name: leaf, site: east, platform: cisco_nxos, mgmt: 192.0.2.1}\n  - {id: absent, name: other, site: west, platform: cisco_nxos, mgmt: 192.0.2.2}\n"} {
		if err := os.WriteFile(filepath.Join(conf, n), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	profile, err := shared.ReadEnvironment(t.Context(), "lab", "")
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.ReadFile(t.Context(), profile.Inventory)
	if err != nil {
		t.Fatal(err)
	}
	var coldOut, coldErr bytes.Buffer
	cold := cli.Run(t.Context(), []string{"--environment", "lab", "cache", "status", "--collection", "--json"}, cli.Env{Home: home, Environ: shared.Environ, Stdout: &coldOut, Stderr: &coldErr})
	if cold != 1 {
		t.Fatalf("cold status: %d %s", cold, &coldErr)
	}
	if _, err := os.Stat(shared.DataRoot()); !os.IsNotExist(err) {
		t.Fatalf("cold status wrote data: %v", err)
	}
	host := netip.MustParseAddr("192.0.2.1")
	c := capture.Capture{Host: host, Prompt: "leaf#", Outputs: []capture.Output{{Command: "show clock", Raw: "unrelated command"}, {Command: "show running-config", Raw: "show running-config\n!Command: show running-config\nversion 10.4\nhostname leaf\nfeature ospf\nleaf#"}}}
	for i := range c.Outputs {
		c.Outputs[i].RecordedAt = time.Unix(1700000000, 0)
	}
	dev, _ := inv.ByAddr(host)
	if err := snapshot.WriteExport(t.Context(), filepath.Join(src, host.String()), "lab", dev, c); err != nil {
		t.Fatal(err)
	}
	_, set, _ := snapshot.ImportSet(t.Context(), profile.CacheDir, "lab", inv, src, false)
	if set == nil {
		t.Fatal("missing immutable import")
	}
	var out, diag bytes.Buffer
	run := func(want int, args ...string) []byte {
		t.Helper()
		out.Reset()
		diag.Reset()
		code := cli.Run(t.Context(), append([]string{"--environment", "lab", "--json"}, args...), cli.Env{Home: home, Environ: shared.Environ, Stdout: &out, Stderr: &diag})
		if code != want {
			t.Fatalf("%v: exit %d (want %d): %s %s", args, code, want, &out, &diag)
		}
		return out.Bytes()
	}
	// An unrequested large command body can be absent. Its pinned receipt still binds the selected configuration.
	if err := os.Remove(filepath.Join(set.RuntimeDir(), host.String(), "01-show-clock.txt")); err != nil {
		t.Fatal(err)
	}
	var status struct {
		Result struct {
			Counts  backup.Counts
			Records []struct {
				backup.Record
				Device struct{ ID string }
			}
		}
	}
	if err := json.Unmarshal(run(1, "cache", "status", "--snapshot", set.ID), &status); err != nil {
		t.Fatal(err)
	}
	if status.Result.Counts.Selected != 2 || status.Result.Counts.Available != 1 || status.Result.Counts.Missing != 1 {
		t.Fatalf("frozen scope %+v", status.Result)
	}
	if err := json.Unmarshal(run(1, "cache", "status", "--snapshot", set.ID, "--select", "site=west"), &status); err != nil {
		t.Fatal(err)
	}
	if len(status.Result.Records) != 1 || status.Result.Records[0].Reason != "not_in_source" || status.Result.Records[0].Device.ID != "absent" {
		t.Fatalf("missing identity %+v", status.Result.Records)
	}
	var checked struct{ Result report.Report }
	if err := json.Unmarshal(run(1, "check", "--snapshot", set.ID, "--select", "id=absent", "--check", "ntp.servers"), &checked); err != nil {
		t.Fatal(err)
	}
	if len(checked.Result.Devices) != 1 || checked.Result.Devices[0].Device.ID != "absent" || checked.Result.Devices[0].Source.Reason != "not_in_source" {
		t.Fatalf("missing report member %+v", checked.Result.Devices)
	}
	run(0, "cache", "status", "--snapshot", set.ID, "--select", "id=measured")
	c.Outputs[1].Raw += "\nchanged"
	if err := snapshot.WriteDir(t.Context(), filepath.Join(set.RuntimeDir(), host.String()), c); err != nil {
		t.Fatal(err)
	}
	status.Result.Records = nil
	if err := json.Unmarshal(run(1, "cache", "status", "--snapshot", set.ID, "--select", "id=measured"), &status); err != nil {
		t.Fatal(err)
	}
	if status.Result.Counts.Invalid != 1 || status.Result.Records[0].Digest != "" {
		t.Fatalf("accepted changed receipt %+v", status.Result)
	}
	for _, op := range [][]string{{"cache", "status", "--snapshot"}, {"check", "--snapshot"}, {"snapshot", "show"}} {
		run(2, append(op, "bad")...)
		run(1, append(op, strings.Repeat("a", 64))...)
	}
	run(2, "cache", "unknown-path", "--help")
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if code := cli.Run(cancelled, []string{"check"}, cli.Env{Home: home, Stdout: io.Discard, Stderr: io.Discard}); code != 130 {
		t.Fatal(code)
	}
}
