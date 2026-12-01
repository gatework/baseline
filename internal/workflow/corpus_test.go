package workflow_test

import (
	"os"
	"slices"
	"testing"

	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/iface"
	"github.com/gatework/netops/store/backup"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/report"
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
			keyword := is.Code
			for _, f := range is.Fields {
				if f.Key == "keyword" {
					keyword = f.Value
				}
			}
			issues[x.Vendor+" "+keyword]++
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
	t.Logf("verified finding evidence references %d", refs)
	verifyPortReceipts(t, rep, lines)
	for _, s := range rep.ByCheck() {
		t.Logf("%-40s %v", s.Check.ID, s.Counts)
	}
}

// Review physical port counts independently of device-level finding counts.
// References to a reciprocal peer must resolve to that peer's verified receipt.
func verifyPortReceipts(t *testing.T, rep report.Report, lines map[evidence.Digest]int) {
	t.Helper()
	digests := make(map[string]evidence.Digest)
	for _, d := range rep.Devices {
		if d.Source.Status == backup.StatusAvailable {
			digests[d.Device.ID] = d.Source.Digest
		}
	}
	counts := map[string]map[string]int{}
	refs, bad := 0, 0
	for _, d := range rep.Devices {
		a := d.PortAccess
		if a == nil {
			continue
		}
		v := d.Device.Vendor
		if counts[v] == nil {
			counts[v] = make(map[string]int)
		}
		seen := make(map[string]bool, len(a.Ports))
		failures := 0
		for _, port := range a.Ports {
			key := iface.Key(port.Name)
			if key == "" || seen[key] || len(port.Evidence) == 0 {
				bad++
			}
			seen[key] = true
			counts[v][port.State]++
			if port.State == baseline.PortFail {
				failures++
			}
			for _, ref := range port.Evidence {
				refs++
				if digests[ref.Device] != ref.Digest || ref.Line < 1 || ref.Line > lines[ref.Digest] {
					bad++
				}
			}
		}
		reported := 0
		for _, res := range d.Results {
			if res.Finding.Rule == "nac.ports" {
				reported += len(res.Finding.Fields)
			}
		}
		if reported != failures {
			bad++
		}
	}
	t.Logf("wired port dispositions by platform %v; verified port references %d", counts, refs)
	if bad > 0 {
		t.Errorf("wired port or receipt mismatches %d", bad)
	}
}
