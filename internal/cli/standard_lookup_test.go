package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestStandardPreviewFindsExistingDraft(t *testing.T) {
	t.Parallel()
	f, snap, dir := managedStandardFixture(t, "{}\n")
	args := standardTestArgs(snap)
	drafts := filepath.Join(filepath.Dir(dir), "data", "changes", "baseline", "standards")
	first := standardText(t, f, append([]string{"preview"}, args...)...)
	_ = nextStandardStep(t, first, "save")
	if _, err := os.Stat(drafts); !os.IsNotExist(err) {
		t.Fatalf("preview created storage or stat failed: %v", err)
	}
	saved := saveStandardTest(t, f, args)
	path := filepath.Join(drafts, saved.Name+".json")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	args[len(args)-1] = `{"min":2,"servers":["192.0.2.80","192.0.2.81"]}`
	again := standardText(t, f, append([]string{"preview"}, args...)...)
	show := nextStandardStep(t, again, "show")
	if !slices.Equal(show, []string{"show", "--environment", "lab", "--name", saved.Name}) ||
		strings.Contains(again, "standard save") || strings.Contains(again, "--confirm") {
		t.Fatalf("duplicate preview %s", again)
	}
	review := standardText(t, f, show...)
	old, next, impact := strings.Index(review, "原参数"), strings.Index(review, "目标 "), strings.Index(review, "受影响设备")
	if old < 0 || next <= old || impact <= next {
		t.Fatalf("review order %s", review)
	}
	for _, linked := range []bool{false, true} {
		c := f
		c.linked = linked
		out := runStandardTest[StandardPreview](t, c, append([]string{"preview"}, args...)...)
		if out.Name != "" || out.PreviewDigest != saved.PreviewDigest {
			t.Fatalf("unexpected JSON discovery: %q", out.Name)
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("changed saved draft: %v", err)
	}
}

func TestStandardPreviewNameCollision(t *testing.T) {
	t.Parallel()
	f, snap, _ := managedStandardFixture(t, "{}\n")
	args := standardTestArgs(snap)
	preview := runStandardTest[StandardPreview](t, f, append([]string{"preview"}, args...)...)
	occupied := "draft-" + preview.PreviewDigest.Short()
	other := slices.Clone(args)
	other[len(other)-1] = `{"min":1}`
	second := runStandardTest[StandardPreview](t, f, append([]string{"preview"}, other...)...)
	store := func(name string) {
		t.Helper()
		runStandardTest[StandardPreview](t, f, slices.Concat([]string{"save"}, other, []string{"--name", name, "--confirm", string(second.PreviewDigest)})...)
	}
	store(occupied)
	store(occupied + "-2")
	text := standardText(t, f, append([]string{"preview"}, args...)...)
	if !strings.Contains(text, "已占用") || strings.Contains(text, "standard show") {
		t.Fatalf("wrong collision handling %s", text)
	}
	save := nextStandardStep(t, text, "save")
	now := runStandardTest[StandardPreview](t, f, save...)
	if now.Name != occupied+"-3" || now.PreviewDigest != preview.PreviewDigest {
		t.Fatalf("wrong new draft %s", now.Name)
	}
	duplicate := slices.Concat([]string{"standard", "save"}, args, []string{"--name", occupied, "--confirm", string(preview.PreviewDigest)})
	if code, _ := f.command(t, duplicate...); code == 0 {
		t.Fatal("allowed overwriting a colliding draft")
	}
	if original := runStandardTest[StandardPreview](t, f, "show", "--name", occupied); original.PreviewDigest != second.PreviewDigest {
		t.Fatal("original was changed")
	}
}

func TestStandardPreviewSkipsIneligibleDrafts(t *testing.T) {
	t.Parallel()
	f, snap, dir := managedStandardFixture(t, "{}\n")
	args := standardTestArgs(snap)
	p := saveStandardTest(t, f, args)
	base := filepath.Join(filepath.Dir(dir), "data", "changes", "baseline", "standards", p.Name)
	raw, err := os.ReadFile(base + ".json")
	if err != nil {
		t.Fatal(err)
	}
	write := func(file string, data []byte) {
		t.Helper()
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	skip := func() {
		t.Helper()
		out := standardText(t, f, append([]string{"preview"}, args...)...)
		if strings.Contains(out, "standard show") || !strings.Contains(out, "standard save") {
			t.Fatalf("matched ineligible record %s", out)
		}
	}
	var r standardRecord
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	r.Edit.Scope = "site=LAB2"
	wrong, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	write(base+".json", wrong)
	skip()
	write(base+".json", raw)
	write(base+".before.json", []byte("{}"))
	skip()
}
