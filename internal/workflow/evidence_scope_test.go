package workflow_test

import (
	"fmt"
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/policy"
	"github.com/gatework/baseline/report"
	"github.com/gatework/baseline/survey"
	"github.com/gatework/baseline/vendors"
)

func inspectConfig(t *testing.T, config, rules string, ids ...assess.RuleID) report.Device {
	t.Helper()
	cat, err := check.New()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Decode([]byte("layers:\n  - name: site\n" + rules))
	if err != nil {
		t.Fatal(err)
	}
	r, err := workflow.New(fakeSource{"sw": config}, vendors.New(nil), pol, cat, workflow.Options{
		WiredAccess: check.WiredAccess, ObservedRules: survey.ObservedRules, ValidateParams: check.ValidateParams, SensitiveParam: check.SensitiveParam,
	})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := r.CheckRules(t.Context(), device.Selector{}, ids, batch.Events[report.Device]{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Devices) != 1 || rep.Devices[0].Error != "" {
		t.Fatalf("device extraction: %+v", rep.Devices)
	}
	return rep.Devices[0]
}

func TestEndpointSourceEvidence(t *testing.T) {
	t.Parallel()
	const log = "hostname sw\nlogging host 192.0.2.1\n"
	const truncated = "hostname sw\nntp server 192.0.2.1\nntp source\n"
	const ntp = "set deviceconfig system ntp-servers primary-ntp-server ntp-server-address 192.0.2.1\n"
	for _, tc := range []struct {
		id          assess.RuleID
		text, param string
		want        report.Status
	}{
		{"logging.hosts", log + "logging source-interface", "endpoints", report.StatusIncomplete},
		{"logging.hosts", log + "logging source-interface", "servers", report.StatusPass},
		{"logging.hosts", log, "endpoints", report.StatusPass},
		{"ntp.servers", truncated, "endpoints", report.StatusIncomplete},
		{"ntp.servers", truncated, "servers", report.StatusPass},
		{"ntp.servers", ntp, "endpoints", report.StatusUnsupported},
		{"ntp.servers", ntp, "servers", report.StatusPass},
	} {
		rules := fmt.Sprintf("    checks:\n      %s: {params: {%s: ['192.0.2.1'], min: 1}}", tc.id, tc.param)
		d := inspectConfig(t, tc.text, rules, tc.id)
		if got := d.Status(tc.id); got != tc.want || len(d.Results) != 0 {
			t.Errorf("%s %s: got %s, want %s: %+v %+v", tc.id, tc.param, got, tc.want, d.Rules, d.Results)
		}
		if _, ok := d.Observed[tc.id]; ok != (tc.want == report.StatusPass) {
			t.Errorf("%s %s: observed %v", tc.id, tc.param, d.Observed)
		}
	}
}

func TestNTPSlotAuthentication(t *testing.T) {
	t.Parallel()
	const id = "ntp.auth"
	const prefix = "set deviceconfig system ntp-servers "
	const primary = prefix + "primary-ntp-server "
	const secondary = prefix + "secondary-ntp-server "
	const pair = primary + "authentication-type symmetric-key key-id 1\n" +
		secondary + "ntp-server-address 192.0.2.2\n" + primary + "ntp-server-address 192.0.2.1\n"
	d := inspectConfig(t, pair+secondary+"authentication-type none\n", "", id)
	if got := d.Status(id); got != report.StatusFail || len(d.Results) != 1 {
		t.Fatalf("mixed authentication: got %s, %+v", got, d.Results)
	}
	objects, _ := d.ObjectsFor(id)
	if len(objects) != 2 || objects[0].Status != report.StatusPass || objects[1].Status != report.StatusFail ||
		objects[1].Subject != "ntp:auth/slot:secondary" || objects[1].Line != 4 {
		t.Fatalf("authentication scope: %+v", objects)
	}
	for _, tc := range []struct {
		tail string
		want report.Status
	}{
		{"", report.StatusFail},
		{secondary + "authentication-type symmetric-key key-id 2", report.StatusPass},
		{secondary + "authentication-type autokey", report.StatusPass},
		{secondary + "authentication-type symmetric-key algorithm unknown", report.StatusIncomplete},
		{secondary + "authentication-type symmetric-key key-id", report.StatusIncomplete},
		{secondary + "authentication-type unsupported", report.StatusIncomplete},
		{secondary + "authentication-type", report.StatusIncomplete},
		{primary + "authentication-type none", report.StatusIncomplete},
	} {
		d := inspectConfig(t, pair+tc.tail, "", id, "ntp.servers")
		if got := d.Status(id); got != tc.want || d.Status("ntp.servers") != report.StatusPass {
			t.Errorf("tail %q: got %s, want %s: %+v", tc.tail, got, tc.want, d.Rules)
		}
	}
	orphan := inspectConfig(t, primary+"authentication-type autokey\n"+secondary+"ntp-server-address 192.0.2.2", "", id)
	if orphan.Status(id) != report.StatusFail || len(orphan.Objects[id]) != 1 || orphan.Objects[id][0].Subject != "ntp:auth/slot:secondary" {
		t.Errorf("unused primary authenticated the secondary: %+v", orphan.Objects)
	}
}

func TestNTPSourceAcrossVRFs(t *testing.T) {
	t.Parallel()
	const id = "ntp.source"
	d := inspectConfig(t, "hostname sw\nntp server vrf blue 192.0.2.1 source Loopback0\nntp server vrf red 192.0.2.1 source Loopback1\n",
		"    checks:\n      ntp.source: {params: {interface: Loopback0}}", id)
	objects, _ := d.ObjectsFor(id)
	const peer = "ntp:source/peer:192.0.2.1/vrf:"
	if len(objects) != 2 || objects[0].Status != report.StatusPass || objects[0].Subject != peer+"blue" ||
		objects[1].Status != report.StatusFail || objects[1].Subject != peer+"red" || d.RuleIncomplete(id) {
		t.Fatalf("source scope: %+v, results: %+v", objects, d.Results)
	}
}

func TestLoginFallbackPartialCommands(t *testing.T) {
	t.Parallel()
	const id = "aaa.login_fallback"
	const config = "hostname sw\naaa new-model\naaa authorization commands 15 default group\naaa authentication login default "
	for login, want := range map[string]report.Status{"local": report.StatusIncomplete, "none": report.StatusFail} {
		d := inspectConfig(t, config+login+"\nline vty 0 4\n login authentication default\n", "", id)
		if got := d.Status(id); got != want || !d.RuleIncomplete(id) || d.Coverage.Status(baseline.FacetAAACommandAuthorization) != evidence.StatusPartial {
			t.Errorf("login %q: got %s want %s, %+v %+v", login, got, want, d.Rules, d.Results)
		}
	}
}

func TestPortWaiversApplyOnlyToNamedMembers(t *testing.T) {
	t.Parallel()
	const config = "hostname sw\ndot1x system-auth-control\n" +
		"interface GigabitEthernet1/0/1\n switchport mode access\n" +
		"interface GigabitEthernet1/0/2\n switchport mode access\n" +
		"interface GigabitEthernet1/0/3\n switchport mode access\n authentication port-control auto\n dot1x pae authenticator\n spanning-tree portfast\n"
	const waiver = "waivers:\n  - {id: W, checks: [iface.edge, nac.ports], reason: lab, owner: ops, expires: 2099-01-01, subject: '%s'}"
	ids := []assess.RuleID{"iface.edge", "nac.ports"}
	for _, subject := range []string{"*/interface:GigabitEthernet1/0/1", report.ObjectKey("interface", "GigabitEthernet1/0/1")} {
		d := inspectConfig(t, config, fmt.Sprintf(waiver, subject), ids...)
		for _, id := range ids {
			objects, _ := d.ObjectsFor(id)
			if len(objects) != 3 || objects[0].Status != report.StatusWaived || objects[1].Status != report.StatusFail || objects[2].Status != report.StatusPass || d.Status(id) != report.StatusFail {
				t.Errorf("subject %s: %s scope: %+v results: %+v", subject, id, objects, d.Results)
			}
		}
		if len(d.Results) != 4 || len(d.Open()) != 2 {
			t.Errorf("subject %s: results: %+v", subject, d.Results)
		}
		for _, outcome := range d.Rules {
			if outcome.Findings != 2 {
				t.Errorf("wrong per-rule count: %+v", outcome)
			}
		}
		for _, result := range d.Results {
			f := result.Finding
			if f.Actual != "1" || len(f.Fields) != 1 || len(f.Evidence) != 1 || result.Open() != (f.Fields[0].Value == "GigabitEthernet1/0/2") ||
				result.Open() != (f.Evidence[0].Line == 5) {
				t.Errorf("mixed member details: %+v", result)
			}
		}
	}
	d := inspectConfig(t, config, fmt.Sprintf(waiver, "*/ports:*"), ids...)
	if len(d.Results) != 2 || len(d.Open()) != 0 || d.Status("nac.ports") != report.StatusWaived || d.Status("iface.edge") != report.StatusWaived {
		t.Fatalf("legacy aggregate waiver: %+v", d.Results)
	}
	const member = "  - {id: one, checks: [nac.ports], reason: lab, owner: ops, expires: 2099-01-01, subject: '*/interface:GigabitEthernet1/0/1'}\n"
	const all = "  - {id: all, checks: [nac.ports], reason: lab, owner: ops, expires: 2099-01-01}\n"
	ordered := inspectConfig(t, config, "waivers:\n"+member+all, "nac.ports")
	if len(ordered.Results) != 2 || len(ordered.Open()) != 0 || ordered.Results[0].Waiver.ID != "one" || ordered.Results[1].Waiver.ID != "all" {
		t.Errorf("individual waiver lost: %+v", ordered.Results)
	}
	ordered = inspectConfig(t, config, "waivers:\n"+all+member, "nac.ports")
	if len(ordered.Results) != 1 || len(ordered.Open()) != 0 || ordered.Results[0].Waiver.ID != "all" {
		t.Errorf("group waiver lost precedence: %+v", ordered.Results)
	}
}

func TestScopedWiredAccessPreservesDeploymentPolicy(t *testing.T) {
	t.Parallel()
	const config = "hostname sw\ndot1x system-auth-control\ninterface GigabitEthernet1/0/1\n switchport mode access\n"
	const rules = "    checks:\n      nac.dot1x: {params: {deployment: 'off'}}"
	d := inspectConfig(t, config, rules, "nac.ports")
	if len(d.Rules) != 1 || d.PortAccess == nil || d.PortAccess.Reason != "deployment_expected_off" || d.WiredDeployment == nil || d.WiredDeployment.Expectation != "off" || d.WiredDeployment.PolicyLayer != "site" {
		t.Fatalf("deployment missing in selected check: %+v %+v", d.WiredDeployment, d.PortAccess)
	}
	if _, ok := d.Policy["nac.dot1x"]; ok {
		t.Fatal("unrequested policy leaked into report")
	}
	d = inspectConfig(t, config, rules, "nac.dot1x")
	if len(d.Rules) != 1 || d.PortAccess != nil || d.WiredDeployment == nil || d.WiredDeployment.Expectation != "off" {
		t.Fatalf("deployment-only query ran port rules: %+v %+v", d.WiredDeployment, d.PortAccess)
	}
}
