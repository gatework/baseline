package workflow_test

import (
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/backup"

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
	endpointEvidence := map[string]int{}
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
		countEndpointEvidence(t, x.Vendor, x.Extraction.Posture, endpointEvidence)
		if x.Extraction.Coverage.Status(baseline.FacetSSHACLSources) == evidence.StatusPartial {
			endpointEvidence["partial SSH ACL sources "+x.Device.Vendor]++
		}
		doc := x.Extraction.Posture.Config
		if doc.RawDigest() != x.Source.Digest {
			t.Error("content digest differs from source")
		}
		lines[x.Source.Digest] = doc.Content().Len()
		full := slices.Contains([]string{"comware", "nxos"}, x.Vendor)
		for _, f := range baseline.CoreFacets() {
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
	t.Logf("management endpoint evidence %v", endpointEvidence)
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
			key := profiles.Interfaces().Key(port.Name)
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

// Count each device once by its least certain bound classic named/numbered ACL.
func countEndpointEvidence(t *testing.T, vendor string, p *baseline.Posture, counts map[string]int) {
	t.Helper()
	switch vendor {
	case "panos":
		for _, s := range p.Logging.Hosts {
			counts["panos receivers"]++
			if s.PortLine > 0 {
				l, ok := p.Config.Content().Line(s.PortLine)
				if !ok || !strings.HasSuffix(strings.TrimSpace(l.Text), " port "+strconv.Itoa(s.Port)) {
					t.Error("syslog port differs from cited declaration")
				}
				if s.Port != 514 {
					counts["panos receivers with explicit nondefault port"]++
				}
			}
		}
	case "comware":
		bound := []string{p.Services.SSH.ACL}
		for _, l := range p.LinesOf(baseline.LineVTY) {
			bound = append(bound, l.ACL)
		}
		for _, c := range p.SNMP.Communities {
			bound = append(bound, c.ACL)
		}
		byKind := map[string]string{}
		for _, name := range bound {
			a, ok := p.ACLs[name]
			if !ok {
				continue
			}
			l, ok := p.Config.Content().Line(a.Line)
			if !ok {
				continue
			}
			w := strings.Fields(l.Text)
			if len(w) < 5 || w[0] != "acl" || w[1] != "number" || w[3] != "name" {
				continue
			}
			kind := "advanced"
			if strings.HasPrefix(w[2], "2") {
				kind = "basic"
			}
			status := byKind[kind]
			switch {
			case a.Sources == nil:
				status = "unknown"
			case !a.SourceRestricted() && status != "unknown":
				status = "unrestricted"
			case status == "":
				status = "restricted"
			}
			byKind[kind] = status
		}
		for kind, status := range byKind {
			counts["comware devices with classic "+kind+" bound ACL "+status]++
		}
	}
}
