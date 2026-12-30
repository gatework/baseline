package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/secret"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/remediate"
)

func manualCommunityPlan() remediate.Plan {
	p := oneDevicePlan()
	p.Waves = nil
	d := &p.Devices[0]
	d.Checks = []assess.RuleID{"snmp.community_acl", "snmp.write_community"}
	d.Actions[0] = remediate.Action{
		Status: remediate.Manual, Reason: "write_not_qualified", Rules: d.Checks,
		Subject: "device:switch/snmp-community-ref:line-7", Lines: []int{7},
		Targets: map[assess.RuleID]remediate.Target{
			"snmp.write_community": {Approved: true, ACL: "2001", CredentialRef: "monitor@new", PreviousCredentialRef: "monitor@old"},
		},
		Stages: []remediate.Stage{
			{Name: "add_monitoring_credential", Verify: "snmp_poll", Commands: []change.Command{{Text: "snmp-agent community read simple {{secret:monitor@new}} acl 2001", Sensitive: true}}},
			{Name: "retire_monitoring_credential", Verify: "snmp_poll", Commands: []change.Command{{Text: "undo snmp-agent community {{secret:monitor@old}}", Sensitive: true}}},
		},
	}
	return seal(p)
}

func TestManualCommunityVerificationUsesBoundVersions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, missing, changed, problem string
	}{
		{name: "verified"},
		{name: "missing original", missing: "monitor@old", problem: "original credential unavailable"},
		{name: "replacement changed", changed: "monitor@new", problem: "replacement credential unavailable or unchanged"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, dir, p := t.Context(), t.TempDir(), manualCommunityPlan()
			opt, ds := harness(t, p)
			for ref, value := range map[string]string{"monitor@old": "original-private", "monitor@new": "replacement-private"} {
				if ref != tc.missing {
					if err := os.WriteFile(filepath.Join(dir, ref), []byte(value), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			err := BindCredentials(ctx, p, opt.StateDir, dir)
			if tc.missing != "" && !errors.Is(err, ErrCredentialsUnbound) || tc.missing == "" && err != nil {
				t.Fatalf("unexpected binding result: %v", err)
			}
			r, err := Run(ctx, p, opt)
			if err == nil || r.Status != "incomplete" || r.Run == "" {
				t.Fatalf("missing manual attempt: %+v %v", r, err)
			}
			if tc.changed != "" {
				if err := os.WriteFile(filepath.Join(dir, tc.changed), []byte("rotated-private"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := CheckCredentialBindings(ctx, p, opt.StateDir, dir); (err == nil) != (tc.problem == "") {
				t.Fatalf("unexpected registration binding check: %v", err)
			}
			id := p.Devices[0].Device.ID
			d := ds[id]
			d.config, d.saved = "after", true
			opt.VerifyOnly, opt.Origin = true, r.Run
			opt.Resolve = BoundFileResolver(dir, opt.StateDir, p.Digest)
			opt.CheckCommunity = func(context.Context, device.Device, secret.Secret) error { return nil }
			opt.Open.Communities = func(context.Context, device.Device, string) ([]baseline.Community, error) {
				return []baseline.Community{{Line: 8, ACL: "2001", Name: secret.New("replacement-private")}}, nil
			}
			check, err := Run(ctx, p, opt)
			dr := check.Devices[id]
			want := tc.problem == ""
			if (err == nil) != want || dr == nil || dr.Problem != tc.problem || dr.Persisted != want ||
				(dr.Actions[0].Status == "verified") != want || dr.BusinessVerified != want || d.writes != 0 || d.saves != 0 {
				t.Fatalf("unexpected manual verification: %+v %v", dr, err)
			}
			body, err := json.Marshal(check)
			if err != nil || bytes.Contains(body, []byte("-private")) {
				t.Fatal("invalid or sensitive receipt")
			}
		})
	}
}

func TestCredentialRefs(t *testing.T) {
	t.Parallel()
	p := testPlan()
	ready := &p.Devices[0].Actions[0]
	ready.Stages[0].Commands = change.Commands("set {{secret:primary@2}} {{secret:secondary@1}}")
	ready.Stages[0].Rollback = change.Commands("restore {{secret:primary@1}} {{secret:secondary@1}}")
	manual := &p.Devices[1].Actions[0]
	manual.Status = remediate.Manual
	manual.Stages[0].Rollback = change.Commands("manual {{secret:ignored@1}}")
	want := map[string]bool{"primary@1": true, "primary@2": true, "secondary@1": true}
	if got := credentialRefs(p); !maps.Equal(got, want) {
		t.Fatalf("references = %v, want %v", got, want)
	}
	if got := credentialRefs(remediate.Plan{}); got == nil || len(got) != 0 {
		t.Fatalf("empty plan references = %#v", got)
	}
}
