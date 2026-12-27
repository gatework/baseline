package repairvendor_test

import (
	"strconv"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/baseline/internal/repairvendor"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/vendors"
)

func TestLiveSourceACLMustMatchReviewedDefinition(t *testing.T) {
	for _, rule := range []assess.RuleID{"service.ssh_acl", "snmp.write_community"} {
		t.Run(string(rule), func(t *testing.T) {
			in := input(t, "remediate/campus.txt", "h3c", rule)
			tgt := remediate.Target{Approved: true, ACL: "2000", ManagementSource: "192.0.2.7", FallbackAccount: "admin", PreviousCredentialRef: "mon@v1", CredentialRef: "mon@v2"}
			in.Targets[rule] = tgt
			in.Subject = assess.NewSubject("service", "ssh")
			if rule == "snmp.write_community" {
				line := in.Posture.SNMP.Communities[0].Line
				in.Subject = assess.NewSubject("snmp-community-ref", "line-"+strconv.Itoa(line))
				in.Lines = []int{line}
			}
			r := repairvendor.Render(in)
			a := remediate.Action{Rules: in.Rules, Targets: in.Targets, SourceACL: r.SourceACL}
			if r.Status != remediate.Manual || !a.SourceACL.Valid() || !repairvendor.SourceACLVerified(in.Device, in.Posture, a) {
				t.Fatal("reviewed ACL not verified")
			}
			const ruleText = "rule 0 permit source 192.0.2.0 0.0.0.255"
			for _, replacement := range []string{
				"rule 0 permit source 0.0.0.0 255.255.255.255",
				ruleText + "\n rule 10 permit source 203.0.113.0 0.0.0.255",
				"rule 0 permit source 203.0.113.0 0.0.0.255",
			} {
				body := strings.Replace(in.Posture.Config.Content().Text(), ruleText, replacement, 1)
				x, _ := vendors.New(nil).For(in.Device.Device, body)
				doc, err := config.Parse(t.Context(), body, x.Dialect(), parse.Limits{})
				if err != nil {
					t.Fatal(err)
				}
				ex, err := x.Extract(t.Context(), in.Device.Device, doc)
				if err != nil {
					t.Fatal(err)
				}
				if repairvendor.SourceACLVerified(in.Device, ex.Posture, a) {
					t.Fatal("changed ACL accepted")
				}
			}
		})
	}
}
