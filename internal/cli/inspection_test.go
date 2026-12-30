package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/baseline/report"
)

func TestSelectedReceiptAndUsage(t *testing.T) {
	t.Parallel()
	for _, command := range []string{"check", "coverage", "survey"} {
		code, out, _ := runStreams(t, command, fixtureBackup, fixtures, "--select", "192.0.2.99", "--json")
		var doc struct {
			Freshness []struct{ Source, Status, SHA256 string }
			Result    struct {
				Source struct{ Selected, Available, Missing int }
			}
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Freshness) != 1 || doc.Freshness[0].Source != "unavailable" || doc.Freshness[0].Status != "missing" || doc.Freshness[0].SHA256 != "" {
			t.Fatalf("%s: missing configuration reported as usable: %+v", command, doc.Freshness)
		}
		c := doc.Result.Source
		if code != cli.ExitIncomplete || c.Selected != 1 || c.Available != 0 || c.Missing != 1 {
			t.Errorf("%s: code %d, source %+v", command, code, c)
		}
		code, out, errText := runStreams(t, command, fixtureBackup, fixtures, "--select", "region=absent", "--json")
		if code != cli.ExitIncomplete || !hasIssue(out, "no_targets") || strings.TrimSpace(errText) != "no_targets (select): no_match" {
			t.Errorf("%s: empty selection: %d %q %q", command, code, out, errText)
		}
	}
	path := filepath.Join(t.TempDir(), "policy.yml")
	if err := os.WriteFile(path, []byte("layers: [{name: sample, checks: {ntp.servers: {params: {order: typo}}}}]"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runStreams(t, "check", fixtureBackup, fixtures, "--policy", path, "--select", "192.0.2.99", "--json")
	if code != cli.ExitUsage || !hasIssue(out, "invalid_arguments") || strings.TrimSpace(errs) != "invalid_arguments" {
		t.Fatalf("invalid policy: %d %q %q", code, out, errs)
	}
	_, _, errs = runStreams(t, "check", fixtureBackup, fixtures, "--policy", path, "--select", "192.0.2.99")
	if !strings.Contains(errs, "ntp.servers") || !strings.Contains(errs, "order") {
		t.Fatalf("human policy diagnostic: %s", errs)
	}
	code, out, errs = runStreams(t, "survey", fixtureBackup, fixtures, "--draft", "-", "--select", "region=lab")
	if code != cli.ExitIncomplete || out != "" || !strings.Contains(errs, "跳过策略草案") {
		t.Fatalf("reference-only draft stdout: %d %q %q", code, out, errs)
	}
}

func TestExplainSavedReportMasksSecrets(t *testing.T) {
	t.Parallel()
	const secret = "synthetic-test-community"
	dir := t.TempDir()
	config := "#\n sysname LAB1-SW01\n#\n snmp-agent\n snmp-agent community read " + secret + "\n#\ninterface GigabitEthernet1/0/1\n#\nreturn\n"
	if err := os.WriteFile(filepath.Join(dir, "LAB1-SW01-192.0.2.123.txt"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	pol := filepath.Join(dir, "policy.yml")
	policy := "layers: [{name: custom, checks: {snmp.default_community: {params: {forbidden: [" + secret + "]}}}}]\nwaivers: [{id: W-LAB, checks: [snmp.default_community], reason: training, owner: lab, expires: 2099-01-01}]\n"
	if err := os.WriteFile(pol, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errText := runStreams(t, "check", fixtureBackup, dir, "--policy", pol, "--json")
	if code != cli.ExitOK || strings.Contains(out+errText, secret) {
		t.Fatalf("check exit %d or unmasked value", code)
	}
	var doc struct{ Result report.Report }
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Result.Devices) != 1 || doc.Result.Devices[0].Status("snmp.default_community") != report.StatusWaived {
		t.Fatal("missing waived finding")
	}
	saved := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(saved, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errText = runStreams(t, "explain", "snmp.default_community", "--snapshot", "missing", "--policy", filepath.Join(dir, "absent.yml"), "--device", "LAB1-SW01", "--report", saved, "--json")
	if code != cli.ExitOK || strings.Contains(out+errText, secret) {
		t.Fatalf("saved explain exit %d or unmasked value", code)
	}
	var header operationHeader
	if json.Unmarshal([]byte(out), &header) != nil || !header.matches("explain") {
		t.Fatalf("wrong explain contract: %+v", header)
	}
	for _, want := range []string{"[REDACTED]", "W-LAB", "custom", "waived", string(doc.Result.Devices[0].Source.Digest)} {
		if !strings.Contains(out, want) {
			t.Errorf("explanation lacks %q", want)
		}
	}
}

func TestExplainPolicyEvidence(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const text = "hostname LAB-SW\nlogging host 192.0.2.1\nlogging source-interface\naaa new-model\naaa authentication login default local\naaa authorization commands 15 default group\n"
	if err := os.WriteFile(filepath.Join(dir, "LAB-SW-192.0.2.1.txt"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(dir, "policy.yml")
	if err := os.WriteFile(policy, []byte("layers: [{name: site, checks: {logging.hosts: {params: {endpoints: ['192.0.2.1']}}}}]"), 0o600); err != nil {
		t.Fatal(err)
	}
	for id, dim := range map[string]evidence.Dimension{"logging.hosts": baseline.FacetLoggingSource, "aaa.login_fallback": baseline.FacetAAACommandAuthorization} {
		code, out, errs := runStreams(t, "--no-settings", "explain", id, fixtureBackup, dir, "--policy", policy, "--device", "LAB-SW", "--json")
		var doc struct {
			Result struct {
				Complete bool
				Coverage map[evidence.Dimension]evidence.Status
				Issues   []evidence.Issue
			}
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil || code != cli.ExitIncomplete || doc.Result.Complete || doc.Result.Coverage[dim] != evidence.StatusPartial || len(doc.Result.Issues) != 1 {
			t.Errorf("%s: err=%v code=%d stderr=%s result=%+v", id, err, code, errs, doc.Result)
		}
	}
}

func TestExplainSavedWiredInterface(t *testing.T) {
	t.Parallel()
	const hostname = "LAB1-SW01"
	ports := []baseline.PortDecision{
		{Name: "GigabitEthernet1/0/1", State: baseline.PortFail, Reason: "mac_only", MACAuth: true,
			Evidence: []evidence.SourceRef{{Device: hostname, Command: "configuration", Line: 7}}},
		{Name: "GigabitEthernet1/0/2", State: baseline.PortExcluded, Reason: "exempt_interfaces", Layer: "printers", Match: "Gi1/0/2"},
		{Name: "GigabitEthernet1/0/3", State: baseline.PortUncertain, Reason: "unknown_control"},
		{Name: "GigabitEthernet1/0/4", State: baseline.PortFail, Reason: "dot1x_missing",
			Evidence: []evidence.SourceRef{{Device: hostname, Command: "configuration", Line: 33}}},
	}
	d := report.Device{Device: device.Device{Name: hostname, ID: "192.0.2.10"}, Wired: baseline.WiredSwitch,
		PortAccess: &baseline.PortAssessment{Status: baseline.PortsEvaluated, Ports: ports},
		Rules:      []assess.RuleOutcome{{Rule: "nac.ports", State: assess.RuleRan, Findings: 1}},
		Results: []report.Result{{Finding: assess.Finding{Rule: "nac.ports", Severity: assess.SeverityMedium,
			Subject:  assess.NewSubject("device", hostname).Child("ports", "nac"),
			Fields:   []evidence.Field{{Key: "interface", Value: ports[0].Name}, {Key: "interface", Value: ports[3].Name}},
			Evidence: append(slices.Clone(ports[0].Evidence), ports[3].Evidence...)}, Waiver: &report.Waiver{ID: "training"}}}}
	rep := report.NewWithChecks(time.Unix(0, 0), []report.Check{{ID: "nac.ports", Severity: assess.SeverityMedium}}, []report.Device{d})
	saved := filepath.Join(t.TempDir(), "check.json")
	writeSnapshot := func() {
		t.Helper()
		body, err := json.Marshal(map[string]any{"schema": "gatework.operation.v2", "operation": "baseline.check", "result_version": 1, "status": "ok", "result": rep})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(saved, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeSnapshot()
	for _, tc := range []struct {
		port   string
		code   int
		state  report.Status
		reason string
		count  int
	}{
		{"gi1/0/1", cli.ExitOK, report.StatusWaived, "mac_only", 1},
		{"GE1/0/2", cli.ExitOK, report.StatusNotApplicable, "exempt_interfaces", 0},
		{"Gi1/0/3", cli.ExitIncomplete, report.StatusIncomplete, "unknown_control", 0},
	} {
		code, out, errs := runStreams(t, "explain", "nac.ports", "--device", hostname, "--report", saved, "--interface", tc.port, "--json")
		var doc struct {
			Result struct {
				Status   report.Status
				Reason   string
				Port     baseline.PortDecision
				Results  []report.Result
				Complete bool
			}
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("port %s exit %d: %v, %s", tc.port, code, err, errs)
		}
		x := doc.Result
		if code != tc.code || x.Status != tc.state || x.Port.Reason != tc.reason || x.Complete != (tc.code == cli.ExitOK) ||
			len(x.Results) != tc.count || strings.Contains(out, ports[3].Name) {
			t.Errorf("port %s: code %d, %+v", tc.port, code, x)
		}
		if tc.count != 0 && (len(x.Results[0].Finding.Evidence) != 1 || x.Results[0].Finding.Evidence[0].Line != 7 || x.Results[0].Waiver == nil) {
			t.Error("waiver and evidence must be scoped to the selected interface")
		}
	}

	rep.Devices[0].PortAccess = &baseline.PortAssessment{Status: baseline.PortsNotApplicable, Reason: "no_required_ports", Ports: ports[1:2]}
	writeSnapshot()
	if code, _ := run(t, "explain", "nac.ports", "--device", hostname, "--report", saved, "--interface", "Gi1/0/99"); code != cli.ExitUsage {
		t.Errorf("unknown interface on an all-excluded switch: exit %d", code)
	}

	// Earlier snapshots still explain the device-level finding, without
	// turning missing per-interface observations into a pass.
	rep.SchemaVersion = 2
	rep.Devices[0].PortAccess = nil
	writeSnapshot()
	if code, out := run(t, "explain", "nac.ports", "--device", hostname, "--report", saved); code != cli.ExitIncomplete || !strings.Contains(out, "training") || !strings.Contains(out, "未记录逐口判定") {
		t.Errorf("previous snapshot: %d %s", code, out)
	}
	if code, out := run(t, "explain", "nac.ports", "--device", hostname, "--report", saved, "--interface", "Gi1/0/1"); code != cli.ExitIncomplete || !strings.Contains(out, "未记录逐口判定") {
		t.Errorf("previous snapshot port lookup: %d %s", code, out)
	}
}

func TestExplainKnownViolationWithPartialConfiguration(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for file, data := range map[string]string{
		"plan.json": `{"selected":[{"host":"192.0.2.1","name":"LAB-SW","vendor":"cisco_nxos","backup_filename":"nx.txt"},
{"host":"192.0.2.2","name":"LAB-CN","vendor":"centec","backup_filename":"cn.txt"}]}`,
		"nx.txt": "no feature dot1x\ninterface Ethernet1/1\n switchport\n dot1x pae future-role\ninterface Ethernet1/2\n switchport\n dot1x pae authenticator\n",
		"cn.txt": "hostname LAB-CN\nline vty 0 4\n login local\nline vty 5 7\n login local\n transport input telnet\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		device, rule          string
		code, line, issueLine int
	}{
		{"LAB-SW", "nac.dot1x", cli.ExitOK, 1, 0},
		{"LAB-CN", "line.vty_ssh_only", cli.ExitIncomplete, 6, 2},
	} {
		code, out, errs := runStreams(t, "--no-settings", "explain", tc.rule, fixtureBackup, dir, "--device", tc.device, "--json")
		var doc struct {
			Result struct {
				Status   report.Status
				Complete bool
				Results  []report.Result
				Issues   []evidence.Issue
			}
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("%s: %v (%s)", tc.rule, err, errs)
		}
		x := doc.Result
		if code != tc.code || x.Status != report.StatusFail || x.Complete != (tc.code == cli.ExitOK) || len(x.Results) != 1 ||
			!slices.ContainsFunc(x.Results[0].Finding.Evidence, func(r evidence.SourceRef) bool { return r.Line == tc.line }) {
			t.Fatalf("%s: exit %d, %+v", tc.rule, code, x)
		}
		if tc.issueLine != 0 && !slices.ContainsFunc(x.Issues, func(i evidence.Issue) bool { return i.Source != nil && i.Source.Line == tc.issueLine }) {
			t.Errorf("%s: missing issue on line %d", tc.rule, tc.issueLine)
		}
	}
	code, out, errs := runStreams(t, "check", "--no-settings", fixtureBackup, dir, "--select", "LAB-CN", "--check", "line.vty_ssh_only,text.comware.password_recovery")
	if code != cli.ExitIncomplete || !strings.Contains(out, "不支持 1") || !strings.Contains(out, "已确认不合规且检查不完整的设备 1 台") {
		t.Fatalf("partial finding and unrelated unsupported rule: exit %d, stdout %q, stderr %q", code, out, errs)
	}
}

func TestWiredDeploymentScope(t *testing.T) {
	t.Parallel()
	const port = "interface Ethernet1/1\n switchport\n"
	const seed = " no shutdown\n dot1x port-control auto\n"
	const sibling = "interface Ethernet1/2\n switchport\n"
	const required = "checks: {nac.dot1x: {params: {deployment: required}}}"
	const off = "checks: {nac.dot1x: {params: {deployment: off}}}"
	for _, tc := range []struct {
		name, config, policy string
		global, ports        report.Status
		state                baseline.WiredConfiguration
		localReady           int
	}{
		{"neither configured", port, "", report.StatusPass, report.StatusNotApplicable, baseline.WiredOff, 0},
		{"required on office switch", port, required, report.StatusFail, report.StatusNotApplicable, baseline.WiredOff, 0},
		{"data center expects off", port, off, report.StatusPass, report.StatusNotApplicable, baseline.WiredOff, 0},
		{"unexpected deployment", "feature dot1x\n" + port + seed + sibling, off, report.StatusFail, report.StatusNotApplicable, baseline.WiredConfigured, 1},
		{"global only", "feature dot1x\n" + port, "", report.StatusFail, report.StatusNotApplicable, baseline.WiredGlobalOnly, 0},
		{"missing interface inventory", "feature dot1x\n", "", report.StatusIncomplete, report.StatusIncomplete, baseline.WiredIndeterminate, 0},
		{"required with missing inventory", "hostname LAB-SW\n", required, report.StatusIncomplete, report.StatusIncomplete, baseline.WiredIndeterminate, 0},
		{"global explicitly forbidden despite missing inventory", "feature dot1x\n", off, report.StatusFail, report.StatusNotApplicable, baseline.WiredIndeterminate, 0},
		{"supplicant only", "feature dot1x\n" + port + seed + " dot1x pae supplicant\n", "", report.StatusFail, report.StatusNotApplicable, baseline.WiredGlobalOnly, 0},
		{"MAC only", port + " dot1x mac-auth-bypass\n", "", report.StatusPass, report.StatusNotApplicable, baseline.WiredOff, 0},
		{"routed authenticator", "feature dot1x\ninterface Ethernet1/1\n no switchport\n" + seed + sibling, "", report.StatusFail, report.StatusNotApplicable, baseline.WiredGlobalOnly, 0},
		{"unknown authenticator", port + " dot1x pae future-role\n", "", report.StatusIncomplete, report.StatusIncomplete, baseline.WiredIndeterminate, 0},
		{"conflicting interface blocks", "interface Ethernet1/1\n no switchport\n dot1x pae authenticator\n" + port, "", report.StatusIncomplete, report.StatusIncomplete, baseline.WiredIndeterminate, 0},
		{"global off", "no feature dot1x\n" + port + seed + sibling, "", report.StatusFail, report.StatusFail, baseline.WiredInterfacesOnly, 1},
		{"all shut", "feature dot1x\n" + port + seed + " shutdown\n", "", report.StatusFail, report.StatusPass, baseline.WiredConfigured, 0},
		{"force authorized", "feature dot1x\n" + port + " no shutdown\n dot1x pae authenticator\n", "", report.StatusFail, report.StatusFail, baseline.WiredConfigured, 0},
		{"port rule disabled", port + seed, "disable: [nac.ports]", report.StatusFail, report.StatusDisabled, baseline.WiredInterfacesOnly, 1},
		{"global rule disabled", port + seed, "disable: [nac.dot1x]", report.StatusDisabled, report.StatusFail, baseline.WiredInterfacesOnly, 1},
		{"excluded trigger", "feature dot1x\n" + port + seed + sibling, "checks: {nac.ports: {params: {exempt_interfaces: [Ethernet1/1]}}}", report.StatusPass, report.StatusFail, baseline.WiredConfigured, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			files := map[string]string{
				"plan.json": `{"selected":[{"host":"192.0.2.1","name":"LAB-SW","vendor":"cisco_nxos","backup_filename":"nx.txt"}]}`,
				"nx.txt":    tc.config,
			}
			args := []string{"--no-settings", "check", fixtureBackup, dir, "--json"}
			if tc.policy != "" {
				files["policy.yml"] = "layers: [{name: lab, " + tc.policy + "}]"
				args = append(args, "-p", filepath.Join(dir, "policy.yml"))
			}
			for file, data := range files {
				if err := os.WriteFile(filepath.Join(dir, file), []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, out, errs := runStreams(t, args...)
			var doc struct{ Result report.Report }
			if err := json.Unmarshal([]byte(out), &doc); err != nil || len(doc.Result.Devices) != 1 {
				t.Fatalf("check: %v, %s", err, errs)
			}
			d := doc.Result.Devices[0]
			scope := d.WiredDeployment
			if scope == nil || scope.Configuration != tc.state || scope.LocalReadyPorts != tc.localReady ||
				d.Status("nac.dot1x") != tc.global || d.Status("nac.ports") != tc.ports {
				t.Fatalf("deployment %+v, global %s, ports %s", scope, d.Status("nac.dot1x"), d.Status("nac.ports"))
			}
			hasAuth := tc.state == baseline.WiredConfigured || tc.state == baseline.WiredInterfacesOnly
			if hasAuth && (len(scope.Interfaces) != 1 || scope.Interfaces[0].Name != "Ethernet1/1" || scope.Interfaces[0].Line == 0) {
				t.Fatalf("missing trigger evidence: %+v", scope)
			}
			if tc.policy == off && (d.PortAccess.Reason != "deployment_expected_off" || scope.PolicyLayer != "lab" || scope.Expectation != "off") {
				t.Fatalf("device intent missing from port decision: %+v, %+v", d.PortAccess, scope)
			}
			if tc.name == "all shut" && !slices.ContainsFunc(d.Results, func(r report.Result) bool {
				return r.Finding.Rule == "nac.dot1x" && slices.ContainsFunc(r.Finding.Evidence, func(e evidence.SourceRef) bool { return e.Line == 6 })
			}) {
				t.Fatal("device finding lost the shutdown statement")
			}
			if tc.name == "global off" {
				p := d.PortAccess.Ports
				if len(p) != 2 || p[0].State != baseline.PortFail || p[0].Reason != "global_disabled" || p[1].State != baseline.PortFail {
					t.Fatalf("unprotected ports: %+v", p)
				}
			}
		})
	}
}

func TestSNMPVersionsWithDisabledRule(t *testing.T) {
	t.Parallel()
	const rule = "snmp.v3_only"
	for _, tc := range []struct {
		name, statement string
		want            []baseline.SNMPVersion
	}{
		{"explicit", " snmp-agent sys-info version v2c v3\n", []baseline.SNMPVersion{{Version: "v2c", Lines: []int{4}}, {Version: "v3", Lines: []int{4}}}},
		{"default", "", []baseline.SNMPVersion{{Version: "v3", VendorDefault: true}}},
		{"unknown", " snmp-agent sys-info version synthetic-private-token\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			for file, content := range map[string]string{
				"LAB-SW-192.0.2.1.txt": "#\n sysname LAB-SW\n snmp-agent\n" + tc.statement + "#\nreturn\n",
				"policy.yml":           "layers: [{name: lab, disable: [snmp.v3_only]}]",
			} {
				if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, snapshot, _ := runStreams(t, "--no-settings", "check", fixtureBackup, dir, "-p", filepath.Join(dir, "policy.yml"), "--json")
			saved := filepath.Join(t.TempDir(), "report.json")
			if err := os.WriteFile(saved, []byte(snapshot), 0o600); err != nil {
				t.Fatal(err)
			}
			code, out, errs := runStreams(t, "explain", rule, "--device", "LAB-SW", "--report", saved, "--json")
			var decoded struct {
				Result struct {
					Status       report.Status
					SNMPVersions []baseline.SNMPVersion `json:"snmp_versions"`
					Coverage     map[evidence.Dimension]evidence.Status
					Results      []report.Result
				}
			}
			if err := json.Unmarshal([]byte(out), &decoded); err != nil {
				t.Fatalf("explain: %v, %s", err, errs)
			}
			r := decoded.Result
			if code != cli.ExitOK || r.Status != report.StatusDisabled || len(r.Results) != 0 ||
				strings.Contains(snapshot+out, "synthetic-private-token") || !reflect.DeepEqual(r.SNMPVersions, tc.want) {
				t.Fatalf("disabled version rule: exit %d, %+v", code, r)
			}
			if tc.name == "unknown" && r.Coverage[baseline.FacetSNMP] != evidence.StatusPartial {
				t.Fatal("unrecognized version must leave SNMP evidence partial")
			}
		})
	}
}

func TestExplainNACPreservesIncompleteSource(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		source report.Source
		reason string
	}{
		{"stale", report.Source{Stale: true}, ""},
		{"partial", report.Source{Reason: "partial_config"}, ""},
		{"future", report.Source{CapturedAt: time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)}, ""},
		{"incomplete_ports", report.Source{}, "partial_config"},
		{"partial_deployment", report.Source{}, ""},
	} {
		d := report.Device{
			Device:     device.Device{ID: "192.0.2.10", Name: "lab-sw"},
			Source:     tc.source,
			Rules:      []assess.RuleOutcome{{Rule: "nac.ports", State: assess.RuleRan}},
			PortAccess: &baseline.PortAssessment{Status: baseline.PortsEvaluated, Reason: tc.reason, Ports: []baseline.PortDecision{{Name: "GigabitEthernet1/0/1", State: baseline.PortPass}}},
		}
		if tc.name == "partial_deployment" {
			d.WiredDeployment = &baseline.WiredDeployment{Partial: true}
		}
		rep := report.NewWithChecks(time.Now(), []report.Check{{ID: "nac.ports", Severity: assess.SeverityMedium}}, []report.Device{d})
		path := filepath.Join(t.TempDir(), "saved.json")
		body, err := json.Marshal(map[string]any{"schema": "gatework.operation.v2", "operation": "baseline.report", "result_version": 1, "status": "partial", "result": rep})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
		for _, filter := range [][]string{nil, {"--interface", "Gi1/0/1"}} {
			args := append([]string{"explain", "nac.ports", "--device", "lab-sw", "--report", path, "--json"}, filter...)
			code, out, _ := runStreams(t, args...)
			var doc struct {
				Result struct {
					Complete bool
					Status   report.Status
				}
			}
			if err := json.Unmarshal([]byte(out), &doc); err != nil || code != cli.ExitIncomplete || doc.Result.Complete || doc.Result.Status != report.StatusIncomplete {
				t.Errorf("%s %v status %s, complete %t, code %d, error %v", tc.name, filter, doc.Result.Status, doc.Result.Complete, code, err)
			}
		}
	}
}
