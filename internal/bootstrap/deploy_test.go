package bootstrap

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"

	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/connectortest"
	drivers "github.com/gatework/net-connector/vendors"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/credential"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/secret"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/deploy"
	"github.com/gatework/baseline/internal/repairvendor"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
)

// Exercise the ordinary plan builder, policy evaluator, native terminal,
// business verification and durable save through one byte-checked dialogue.
func TestRemediationNativeComware(t *testing.T) {
	const name = "LAB1-10-SW01"
	const target = "198.51.100.50"
	const add = "ntp-service unicast-server " + target
	src := "../../testdata/backup"
	app, err := Build(Config{Source: src, Policy: Policy{Inline: []byte("layers:\n- name: time\n  checks:\n    ntp.servers: {params: {servers: [" + target + "], order: any, exclusive: false}}\n")}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sel, err := device.ParseSelector("192.0.2.11")
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	selection, err := app.Runner.Select(ctx, sel)
	if err != nil {
		t.Fatal(err)
	}
	fresh, models, err := app.Runner.ReviewInputs(ctx, selection, []assess.RuleID{"ntp.servers"})
	if err != nil {
		t.Fatal(err)
	}
	fresh.Devices[0].Source.Origin, fresh.Devices[0].Source.Identity = cache.SourceCollected, cache.IdentityMatched
	fresh.Devices[0].Source.TimeBasis = report.TimeObservation
	fresh.Devices[0].Source.CapturedAt = time.Now().UTC()
	// Exercise the full wire dialogue with a synthetic session. No real
	// hardware qualification is added to the release registry.
	p, err := remediate.BuildContext(ctx, nil, fresh, models, func(in remediate.RenderInput) remediate.RenderResult {
		r := repairvendor.Render(in)
		if r.Status != remediate.Manual || r.Reason != "write_not_qualified" {
			t.Fatalf("unqualified script: %+v", r)
		}
		r.Status, r.Reason = remediate.Ready, ""
		return r
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Waves) != 1 || len(p.Devices) != 1 || len(p.Devices[0].Actions) != 1 {
		t.Fatalf("fixture plan not actionable: %+v", p)
	}
	p, err = p.WithPersistence(reviewProcedure)
	if err != nil {
		t.Fatal(err)
	}
	if ValidateWriteScope(p) == nil {
		t.Fatal("production gate accepted simulation")
	}
	body, err := os.ReadFile(filepath.Join(src, name+"-192.0.2.11.txt"))
	if err != nil {
		t.Fatal(err)
	}
	before := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(body)), "dis cur\n")), "<"+name+">"))
	after := strings.Replace(before, " ntp-service enable", " ntp-service enable\n "+add, 1)
	prompt := "<" + name + ">"
	show := func(command, output string) connectortest.Step {
		return connectortest.Reply(command+"\n", command+"\r\n"+strings.ReplaceAll(output, "\n", "\r\n")+"\r\n"+prompt)
	}
	running := func(body string) connectortest.Step { return show("display current-configuration", body) }
	const status = "Clock status: synchronized\nReference clock ID: 198.51.100.50"
	st := show("display ntp-service status", status)
	dialogue := []connectortest.Step{
		connectortest.Send(prompt), show("screen-length disable", ""),
		running(before), show("display saved-configuration", before), running(before),
		connectortest.Reply("system-view\n", "system-view\r\n["+name+"]"),
		connectortest.Reply(add+"\n", add+"\r\n["+name+"]"),
		show("return", ""), running(after), st, running(after), st, running(after),
		show("save force", "Saved the current configuration to mainboard device successfully."),
		show("display saved-configuration", after), connectortest.Hangup("quit\n"),
	}
	dial, err := connector.NewDialer(connector.Options{Transport: connectortest.NewDialer(t, dialogue), Registry: drivers.Builtin(), Credentials: credential.Static{Username: "operator", Password: secret.New("synthetic")}})
	if err != nil {
		t.Fatal(err)
	}
	var active *connector.Session
	open := deploy.OpenSession{Authorize: func(d device.Device) error {
		if d.ID != p.Devices[0].Device.ID {
			return errors.New("unexpected device")
		}
		return nil
	},
		Open: func(ctx context.Context, d device.Device, fn func(context.Context, deploy.Session) error) (error, error) {
			d.Platform = "h3c"
			return dial.Open(ctx, d, func(ctx context.Context, s *connector.Session) error {
				active = s
				return fn(ctx, &nativeSession{Session: s})
			})
		}}
	readbackPorts(&open, nil)
	probe := func(ctx context.Context, r deploy.ProbeRequest) error {
		switch r.Phase {
		case "prepare_persistence", "persisted":
			expect := before
			if r.Phase == "persisted" {
				expect = after
			}
			read, err := active.Show(ctx, "display saved-configuration")
			if err != nil || read != expect {
				return errors.New("wrong saved configuration")
			}
		case "verify":
			read, err := active.Show(ctx, "display ntp-service status")
			if err != nil || read != status {
				return errors.New("unconfirmed clock source")
			}
		case "prepare", "stage_owned", "save_owned": // One writer owns the fixture.
		default:
			return errors.New("unexpected verification phase")
		}
		return nil
	}
	result, err := deploy.Run(ctx, p, deploy.Options{Confirm: p.Digest, StateDir: t.TempDir(), Open: open, Assess: app.LiveAssessment(selection), Probe: probe})
	if err != nil {
		t.Fatalf("native rollout failed: %+v %v", result.Devices[p.Devices[0].Device.ID], err)
	}
	found := result.Devices[p.Devices[0].Device.ID]
	if !found.Persisted || !found.ConfigVerified || !found.BusinessVerified || len(found.Stages) != 1 || found.Stages[0].Ack.Accepted != 1 {
		t.Fatal(found)
	}
}

func TestIntermediateMonitoringReadback(t *testing.T) {
	const host = "192.0.2.42"
	p := &baseline.Posture{Time: baseline.Time{Source: "Loopback0", NTP: []baseline.Server{{Host: host, Rank: baseline.RankSecondary, VRF: "MGMT"}}}}
	for _, tc := range []struct {
		name, verify, target string
		want                 bool
	}{
		{"replace_slot_1", "ntp_sync", host + " port=123 vrf=MGMT source=Loopback0", false},
		{"replace_slot_2", "ntp_sync", host + " port=123 vrf=MGMT source=Loopback0", true},
		{"configure_targets", "ntp_sync", host + " port=123 vrf=MGMT source=Loopback0", true},
		{"configure_targets", "ntp_sync", host + " port=123 vrf=OTHER source=Loopback0", false},
		{"configure_targets", "syslog_received", host, false},
	} {
		st := remediate.Stage{Name: tc.name, Verify: tc.verify, Targets: []string{tc.target}}
		if got := monitoringTargetsPresent(p, st); got != tc.want {
			t.Errorf("%+v got %t", st, got)
		}
	}
	p.Time.NTP = append(p.Time.NTP, baseline.Server{Host: host, VRF: "OTHER"})
	if monitoringTargetsPresent(p, remediate.Stage{Name: "retire_targets", Verify: "ntp_sync", Targets: []string{host}}) {
		t.Fatal("ambiguous host authorized retirement")
	}
}
