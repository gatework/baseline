package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/snapshot"
)

func managedStandardFixture(t *testing.T, settings string) (boundFixture, string, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "gatework")
	dir := filepath.Join(root, "environments", "lab", "config")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for file, body := range map[string]string{
		filepath.Join(root, "gatework.yml"):   "layout_version: 4\n",
		filepath.Join(dir, "environment.yml"): "inventory: inventory.yml\n",
		filepath.Join(dir, "inventory.yml"):   "devices:\n  - {id: leaf1, name: leaf1, mgmt: 192.0.2.1, platform: cisco_nxos, site: LAB1}\n  - {id: leaf2, name: leaf2, mgmt: 192.0.2.2, platform: h3c, site: LAB2}\n",
		filepath.Join(dir, "baseline.yml"):    settings,
		filepath.Join(dir, "ntp.yml"):         "layers: [{name: original, checks: {ntp.servers: {params: {min: 3}}}}]\n",
	} {
		if err := os.WriteFile(file, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	layout := nboot.Env{App: "baseline", Home: root, Environ: map[string]string{"GATEWORK_HOME": root, "GATEWORK_ENVIRONMENT": "lab"}}
	ctx := t.Context()
	p, err := layout.ReadEnvironment(ctx, "lab", "")
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.ReadFile(ctx, p.Inventory)
	if err != nil {
		t.Fatal(err)
	}
	d := inv.All()[0]
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Begin(ctx, s, []device.Device{d}); err != nil {
		t.Fatal(err)
	}
	r, err := backup.Save(ctx, s, d, []byte("version 10.4\nhostname leaf1\nntp server 192.0.2.18\n"), time.Now().Add(-time.Minute), cache.SourceCollected)
	if err != nil {
		t.Fatal(err)
	}
	if err := backup.Finish(ctx, s, []backup.FileReceipt{r}); err != nil {
		t.Fatal(err)
	}
	one, _ := device.New([]device.Device{d})
	_, set, err := snapshot.ImportSetAt(ctx, p.Storage(), "lab", one, s.Root(), false)
	if err != nil {
		t.Fatal(err)
	}
	return boundFixture{Env{Home: root, Environ: layout.Environ}, p, inv}, set.ID, dir
}

func TestStandardLifecycle(t *testing.T) {
	t.Parallel()
	for name, settings := range map[string]string{
		"default": "{}\n",
		"inline":  "policy: {layers: [{name: orig, checks: {ntp.servers: {params: {min: 3}}}}]}\n",
		"file":    "policy: ntp.yml\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, set, dir := managedStandardFixture(t, settings)
			path := filepath.Join(dir, "baseline.yml")
			if name == "file" {
				path = filepath.Join(dir, "ntp.yml")
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			args := []string{"--select", "site=LAB1", "--snapshot", set, "--check", "ntp.servers", "--params", `{"servers":["192.0.2.9","192.0.2.11"]}`}
			entry := func(action string, flags ...string) StandardPreview {
				t.Helper()
				cmd := append([]string{"standard", action}, args...)
				code, raw := f.command(t, append(cmd, flags...)...)
				var out struct{ Result StandardPreview }
				if code != 0 || json.Unmarshal(raw, &out) != nil || !out.Result.PreviewDigest.Valid() || out.Result.Devices != 1 {
					t.Fatalf("exit %d %s: %s", code, action, raw)
				}
				return out.Result
			}
			pre := entry("preview")
			changes := filepath.Join(filepath.Dir(dir), "data", "changes", "baseline", "standards")
			if _, err := os.Stat(changes); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("preview wrote files")
			}
			confirm := []string{"--confirm", string(pre.PreviewDigest), "--name", "review"}
			saved := entry("save", confirm...)
			if saved.Name != "review" || saved.CandidateDigest != pre.CandidateDigest {
				t.Fatal("save mismatch")
			}
			if code, _ := f.command(t, append(append([]string{"standard", "save"}, args...), confirm...)...); code == 0 {
				t.Fatal("saved twice")
			}
			if got, _ := os.ReadFile(path); !bytes.Equal(got, before) {
				t.Fatal("save replaced formal")
			}
			if code, raw := f.command(t, "standard", "show", "--name", "review"); code != 0 || !bytes.Contains(raw, []byte("192.0.2.9")) || !bytes.Contains(raw, []byte(pre.CandidateDigest)) {
				t.Fatalf("review %d %s", code, raw)
			}
			cmd := []string{"standard", "publish", "--name", "review", "--ticket", "CHG-42", "--confirm", string(pre.CandidateDigest)}
			linked := f
			linked.linked = true
			if code, _ := linked.command(t, cmd...); code == 0 {
				t.Fatal("linked publish")
			}
			if code, raw := f.command(t, cmd...); code != 0 {
				t.Fatalf("publish exit %d %s", code, raw)
			}
			if got, _ := os.ReadFile(path); !bytes.Contains(got, []byte("192.0.2.9")) {
				t.Fatal("missing published parameters")
			}
			for _, site := range []string{"LAB1", "LAB2"} {
				code, body := f.command(t, "standard", "show", "--select", "site="+site, "--check", "ntp.servers")
				if code != 0 || bytes.Contains(body, []byte("192.0.2.9")) != (site == "LAB1") || !bytes.Contains(body, []byte(pre.CandidateDigest)) {
					t.Fatalf("incorrect site %s: %s", site, body)
				}
			}
			restore := []string{"standard", "publish", "--rollback", "--name", "review", "--ticket", "CHG-43", "--confirm", string(pre.StandardDigest)}
			if code, raw := f.command(t, restore...); code != 0 {
				t.Fatalf("restore exit %d %s", code, raw)
			}
			if got, _ := os.ReadFile(path); !bytes.Equal(got, before) {
				t.Fatal("rollback did not restore original")
			}
		})
	}
}

func TestStandardSuggestionAndScope(t *testing.T) {
	t.Parallel()
	f, set, dir := managedStandardFixture(t, "policy: ntp.yml\n")
	f.linked = true
	f.OperatorEnvironment = "lab"
	args := []string{"--select", "site=LAB1", "--snapshot", set, "--check", "ntp.servers", "--min-samples", "1"}
	code, raw := f.command(t, append([]string{"standard", "suggest"}, args...)...)
	var doc struct{ Result StandardSuggestions }
	if code != 0 || json.Unmarshal(raw, &doc) != nil || len(doc.Result.Recommendations) != 1 || !doc.Result.Recommendations[0].Reference.Valid() || bytes.Contains(raw, []byte("192.0.2.")) {
		t.Fatalf("suggest exit %d %s", code, raw)
	}
	args = append(args, "--recommendation", string(doc.Result.Recommendations[0].Reference))
	cmd := append([]string{"standard", "preview"}, args...)
	code, raw = f.command(t, cmd...)
	var preview struct{ Result StandardPreview }
	if code != 0 || json.Unmarshal(raw, &preview) != nil || !preview.Result.PreviewDigest.Valid() || bytes.Contains(raw, []byte("192.0.2.")) {
		t.Fatalf("preview exit %d %s", code, raw)
	}
	for _, bad := range [][]string{{"--exclude", "id=leaf2"}, {"--select", "site=LAB2"}, {"--params", `{"min":1}`}, {"--quorum", "0.1"}, {"--live"}} {
		if code, _ := f.command(t, append(slices.Clone(cmd), bad...)...); code == 0 {
			t.Fatalf("accepted %v", bad)
		}
	}
	save := append([]string{"standard", "save"}, args...)
	save = append(save, "--name", "review", "--confirm", string(evidence.DigestString("wrong")))
	if code, _ := f.command(t, save...); code == 0 {
		t.Fatal("wrong confirm accepted")
	}
	save[len(save)-1] = string(preview.Result.PreviewDigest)
	if code, raw := f.command(t, save...); code != 0 {
		t.Fatalf("save %d %s", code, raw)
	}
	local := f
	local.linked = false
	local.OperatorEnvironment = ""
	if code, raw := local.command(t, "standard", "show", "--name", "review"); code != 0 || !bytes.Contains(raw, []byte("192.0.2.18")) {
		t.Fatalf("review recommended target %d %s", code, raw)
	}
	if err := os.WriteFile(filepath.Join(dir, "ntp.yml"), []byte("layers: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f.linked = false
	f.OperatorEnvironment = ""
	if code, _ := f.command(t, "standard", "publish", "--confirm", string(preview.Result.CandidateDigest), "--name", "review", "--ticket", "CHG-42"); code == 0 {
		t.Fatal("changed standard accepted")
	}
}

func TestStandardReviewPagination(t *testing.T) {
	t.Parallel()
	f, set, _ := managedStandardFixture(t, "policy: ntp.yml\n")
	args := []string{"--snapshot", set, "--select", "site=LAB1", "--check", "ntp.servers", "--params", `{"min":2}`}
	read := func(c boundFixture, cmd []string) StandardPreview {
		t.Helper()
		code, raw := c.command(t, cmd...)
		var out struct{ Result StandardPreview }
		if code != 0 || json.Unmarshal(raw, &out) != nil || !out.Result.PreviewDigest.Valid() {
			t.Fatalf("exit %d %s", code, raw)
		}
		return out.Result
	}
	first := read(f, append([]string{"standard", "preview"}, args...))
	if first.Impact.Total == 0 {
		t.Fatal("missing comparison rows")
	}
	page := []string{"--offset", "1", "--revision", string(first.Impact.Revision), "--limit", "1"}
	linked := f
	linked.linked = true
	linked.OperatorEnvironment = "lab"
	next := read(linked, append(append([]string{"standard", "preview"}, args...), page...))
	if next.PreviewDigest != first.PreviewDigest || next.Impact.Revision != first.Impact.Revision || len(next.Impact.Layers) > 0 {
		t.Fatal("pagination changed preview")
	}
	save := append(append([]string{"standard", "save"}, args...), "--name", "candidate", "--confirm", string(first.PreviewDigest))
	if code, _ := f.command(t, append(slices.Clone(save), page...)...); code == 0 {
		t.Fatal("save accepted a continuation")
	}
	read(f, save)
	again := read(f, append([]string{"standard", "show", "--name", "candidate"}, page...))
	if again.PreviewDigest != first.PreviewDigest {
		t.Fatal("candidate page digest drift")
	}
	if code, _ := linked.command(t, "standard", "show", "--name", "candidate"); code == 0 {
		t.Fatal("linked caller read private candidate")
	}
}

func TestStandardPreparedWriteRetry(t *testing.T) {
	t.Parallel()
	a := app{env: Env{Environ: map[string]string{"GATEWORK_HOME": t.TempDir()}}}
	base, err := a.standardPath("lab", "retry")
	if err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{".before.json", ".rollback.json"} {
		intent := StandardPublication{Environment: "lab", Name: "retry", Ticket: "CHG-100"}
		if err := a.prepareStandardWrite(t.Context(), base+suffix, intent); err != nil {
			t.Fatal(err)
		}
		if err := a.prepareStandardWrite(t.Context(), base+suffix, intent); err != nil {
			t.Fatal(err)
		}
		intent.Ticket = "CHG-101"
		if err := a.prepareStandardWrite(t.Context(), base+suffix, intent); err == nil {
			t.Fatal("reused prepared record with a different ticket")
		}
	}
}
