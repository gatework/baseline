package workflow_test

import (
	"os"
	"slices"
	"testing"

	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store/backup"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/bootstrap"
)

// TestPrivateCorpus checks a real backup directory kept outside the
// repository (STANDARD TST-3): every configuration must be recognized and
// extracted, and the full-coverage vendors must decode every facet with no
// unrecognized management statement. It prints aggregates only.
func TestPrivateCorpus(t *testing.T) {
	dir := os.Getenv("BASELINE_CORPUS")
	if dir == "" {
		t.Skip("BASELINE_CORPUS not set")
	}
	app, err := bootstrap.Build(bootstrap.Config{Source: dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	xs, err := app.Runner.Extract(t.Context(), device.Selector{})
	if err != nil {
		t.Fatal(err)
	}
	vendors := map[string]int{}
	issues := map[string]int{}
	source := backup.Counts{}
	failures := map[string]int{}
	lines := map[evidence.Digest]int{}
	for _, x := range xs {
		source.Add(x.Source.Status)
		if x.Source.Status == backup.StatusMissing {
			if x.Error == "" || x.Source.Reason == "" {
				t.Error("missing receipt without failure")
			}
			continue
		}
		if x.Error != "" {
			failures[x.Error]++
			continue
		}
		vendors[x.Vendor]++
		doc := x.Extraction.Posture.Config
		if doc.RawDigest() != x.Source.Digest {
			t.Error("content digest differs from source")
		}
		lines[x.Source.Digest] = doc.Content().Len()
		full := slices.Contains([]string{"comware", "nxos"}, x.Vendor)
		for _, f := range baseline.Facets() {
			if s := x.Extraction.Coverage.Status(f); full && s != evidence.StatusComplete {
				failures[x.Vendor+" "+string(f)+" "+string(s)]++
			}
		}
		for _, is := range x.Extraction.Issues {
			issues[x.Vendor+" "+is.Fields[1].Value]++
		}
	}
	if len(failures) != 0 {
		t.Errorf("extraction failures by code and facet %v", failures)
	}
	t.Logf("selected %d, source %+v, by extractor %v", len(xs), source, vendors)
	for k, n := range issues {
		t.Logf("unrecognized %6d %s", n, k)
	}
	rep, err := app.Runner.Check(t.Context(), device.Selector{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Devices) != len(xs) {
		t.Errorf("check covered %d devices, extract %d", len(rep.Devices), len(xs))
	}
	if rep.Source != source {
		t.Error("source counts differ between commands")
	}
	refs, bad := 0, 0
	for _, d := range rep.Devices {
		for _, r := range d.Results {
			for _, ref := range r.Finding.Evidence {
				refs++
				if ref.Digest != d.Source.Digest || ref.Line < 1 || ref.Line > lines[d.Source.Digest] {
					bad++
				}
			}
		}
	}
	if bad > 0 {
		t.Errorf("%d of %d evidence references have the wrong digest or line", bad, refs)
	}
	t.Logf("verified evidence references %d", refs)
	for _, s := range rep.ByCheck() {
		t.Logf("%-40s %v", s.Check.ID, s.Counts)
	}
}
