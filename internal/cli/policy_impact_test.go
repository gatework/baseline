package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/evidence"
)

func TestPolicyImpactComparison(t *testing.T) {
	t.Parallel()
	f := newBoundFixture(t)
	set := f.importConfig(t, f.inv.All()[0], "version 10.4\nhostname leaf\nntp server 192.0.2.10\n")
	file := filepath.Join(t.TempDir(), "candidate.yml")
	raw := []byte(`
layers:
  - name: private-operator-layer
    checks:
      ntp.servers: {params: {min: 1}}
      logging.hosts: {severity: critical}
  - name: unreachable
    scope: ["hostname=leaf2"]
    disable: [ntp.servers]
`)
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"check", "--offline", "--snapshot", set.ID, "--check", "ntp.servers,logging.hosts,snmp.default_community", "--policy", file, "--impact", "--limit", "1"}
	code, body := f.command(t, args...)
	var wire struct {
		Operation string
		Result    PolicyImpact
	}
	if err := json.Unmarshal(body, &wire); code != 0 || err != nil || wire.Operation != "baseline.policy.impact" {
		t.Fatalf("exit %d, %s %v", code, body, err)
	}
	for _, bad := range []string{"private-operator-layer", "192.0.2.", "leaf", "config_resolved", "report_id", "plan_id"} {
		if bytes.Contains(body, []byte(bad)) {
			t.Fatalf("unsafe %s: %s", bad, body)
		}
	}
	impact := wire.Result
	if !impact.StandardDigest.Valid() || impact.PolicyDigest != evidence.DigestOf(raw) || impact.PolicyBasis != policyTrial ||
		impact.Counts["cleared_by_policy"] != 1 || impact.Counts["severity_changed"] != 1 || impact.AffectedDevices != 1 ||
		impact.AffectedObjects != 2 || impact.Relaxations != 1 || len(impact.Rows) != 1 || len(impact.Rows[0].Relaxations) == 0 || impact.NextOffset != 1 ||
		len(impact.Layers) != 2 || impact.Layers[0].NewlyMatched != 1 || len(impact.Layers[0].Sample) != 1 || impact.Layers[0].Matched != 1 || impact.Layers[1].Unmatched != 1 {
		t.Fatalf("impact %s", body)
	}
	code, body = f.command(t, append(slices.Clone(args), "--offset", "1", "--revision", string(impact.Revision))...)
	var next struct{ Result PolicyImpact }
	if err := json.Unmarshal(body, &next); code != 0 || err != nil || next.Result.NextOffset != 0 || len(next.Result.Rows) != 1 ||
		next.Result.Rows[0].Rule == impact.Rows[0].Rule || next.Result.Revision != impact.Revision {
		t.Fatalf("next %s %v", body, err)
	}
	for _, extra := range [][]string{{"--offset", "1"}, {"--live"}, {"--export", "denied.xlsx"}, {"--offset", "1", "--revision", string(evidence.DigestString("old"))}} {
		if code, _ := f.command(t, append(slices.Clone(args), extra...)...); code == 0 {
			t.Errorf("unexpected success %v", extra)
		}
	}
	if err := os.WriteFile(file, append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if code, _ := f.command(t, append(slices.Clone(args), "--offset", "1", "--revision", string(impact.Revision))...); code == 0 {
		t.Fatal("allowed pagination after policy replacement")
	}
}

func TestStandardDigestAndTrialSeparation(t *testing.T) {
	t.Parallel()
	f := newBoundFixture(t)
	set := f.importConfig(t, f.inv.All()[0], "version 10.4\nhostname leaf\nntp server 192.0.2.10\n")
	file := filepath.Join(t.TempDir(), "candidate.yml")
	raw := []byte("layers: [{name: private, checks: {ntp.servers: {params: {min: 1}}}}]\n")
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"check", "--offline", "--snapshot", set.ID, "--check", "ntp.servers"}
	for _, trial := range []bool{false, true} {
		var wire struct{ Result report.Report }
		if trial {
			args = append(args, "--policy", file)
		}
		code, body := f.command(t, args...)
		if err := json.Unmarshal(body, &wire); code != 0 || err != nil {
			t.Fatalf("result %d %s %v", code, body, err)
		}
		r := wire.Result
		if trial {
			if r.PolicyDigest != evidence.DigestOf(raw) || r.PolicyBasis != policyTrial || r.StandardDigest != "" ||
				r.Devices[0].ParamLayers["ntp.servers"]["min"] != "private" {
				t.Fatal(string(body))
			}
		} else if !r.StandardDigest.Valid() || r.PolicyDigest != "" || r.PolicyBasis != policyFormal {
			t.Fatal(string(body))
		}
	}
}

func TestPolicyImpactIssuedPlan(t *testing.T) {
	t.Parallel()
	f := newBoundFixture(t)
	f.OperatorEnvironment = ""
	set := f.importConfig(t, f.inv.All()[0], "version 10.4\nhostname leaf\nntp server 192.0.2.10\n")
	code, body := f.command(t, "change", "--plan", "--environment", "lab", "--snapshot", set.ID, "--check", "ntp.servers")
	var receipt struct{ Result planSummary }
	if err := json.Unmarshal(body, &receipt); err != nil || code != 0 || !evidence.Digest(receipt.Result.Digest).Valid() {
		t.Fatalf("issue %d %s %v", code, body, err)
	}
	file := filepath.Join(t.TempDir(), "candidate.yml")
	data := []byte("layers: [{name: site, checks: {ntp.servers: {params: {min: 1}}}}]\n")
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"check", "--environment", "lab", "--offline", "--snapshot", set.ID, "--policy", file, "--impact", "--review-plan", receipt.Result.Digest}
	for _, tc := range []struct {
		check                  string
		code, changed, unknown int
	}{
		{"ntp.servers", ExitOK, 1, 0},
		{"logging.hosts", ExitIncomplete, 0, 1},
	} {
		code, body = f.command(t, append(slices.Clone(args), "--check", tc.check)...)
		var result struct{ Result PolicyImpact }
		if err := json.Unmarshal(body, &result); err != nil || code != tc.code || len(result.Result.Plans) != 1 {
			t.Fatalf("plan %d %s %v", code, body, err)
		}
		plan := result.Result.Plans[0]
		if plan.Affected != tc.changed || plan.Unknown != tc.unknown || plan.Digest != receipt.Result.Digest {
			t.Fatalf("impact %s", body)
		}
	}
	if code, _ := f.command(t, append(slices.Clone(args), "--review-plan", "./plan")...); code == 0 {
		t.Fatal("accepted plan path")
	}
	f.OperatorEnvironment = "lab"
	if code, _ := f.command(t, args...); code == 0 {
		t.Fatal("exposed private plans to a managed caller")
	}
}

func TestImpactLayerAndRowContinuations(t *testing.T) {
	t.Parallel()
	ref := evidence.DigestString("fixed")
	p := PolicyImpact{Layers: make([]ImpactLayer, 250), Rows: make([]ImpactRow, 100), Revision: ref}
	for i := range p.Layers {
		p.Layers[i] = ImpactLayer{Index: i + 1, Sample: []string{string(ref), string(ref), string(ref)}}
	}
	for i := range p.Rows {
		p.Rows[i].Rule = string(bytes.Repeat([]byte("a"), 500))
	}
	for next, seen := 0, 0; ; {
		q := p
		o := checkOptions{layerOffset: next, limit: 100}
		if next > 0 {
			o.revision = string(ref)
		}
		if err := q.page(o); err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(q)
		if err != nil || len(body) >= 60<<10 {
			t.Fatalf("oversize page: %d %v", len(body), err)
		}
		if next == 0 && (q.NextOffset == 0 || q.NextOffset >= 100) || next > 0 && len(q.Rows) != 0 {
			t.Fatal("incorrect row continuation")
		}
		for _, l := range q.Layers {
			seen++
			if l.Index != seen {
				t.Fatal("layer skipped")
			}
		}
		next = q.NextLayerOffset
		if next == 0 {
			if seen != 250 {
				t.Fatalf("only %d layers", seen)
			}
			break
		}
	}
	if err := p.page(checkOptions{layerOffset: 32, revision: string(evidence.DigestString("other"))}); err == nil {
		t.Fatal("unbound layer continuation")
	}
}
