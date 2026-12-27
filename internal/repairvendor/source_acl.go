package repairvendor

import (
	"slices"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/token"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
)

func usesSourceACL(id assess.RuleID) bool {
	return id == "service.ssh_acl" || id == "snmp.default_community" || id == "snmp.community_acl" || id == "snmp.write_community"
}

func bindSourceACL(in remediate.RenderInput, result remediate.RenderResult) remediate.RenderResult {
	if !slices.ContainsFunc(in.Rules, usesSourceACL) || (result.Status != remediate.Ready && result.Status != remediate.Manual) {
		return result
	}
	result.SourceACL = sourceACLDigest(in)
	if !result.SourceACL.Valid() {
		return blocked("管理来源 ACL 的定义或顺序无法完整确认")
	}
	return result
}

// SourceACLVerified requires the live, ordered permit list to match the one
// that authorized this change. A successful login or poll cannot establish
// that other clients are still excluded.
func SourceACLVerified(d report.Device, p *baseline.Posture, a remediate.Action) bool {
	if !slices.ContainsFunc(a.Rules, usesSourceACL) {
		return true
	}
	if !a.SourceACL.Valid() {
		return false
	}
	return a.SourceACL == sourceACLDigest(remediate.RenderInput{Device: d, Posture: p, Rules: a.Rules, Targets: a.Targets})
}

func sourceACLDigest(in remediate.RenderInput) evidence.Digest {
	if in.Posture == nil || in.Posture.Config == nil || !in.Device.Coverage.Complete(baseline.FacetACL) {
		return ""
	}
	dialect := devicePlatform(in.Device.Device)
	for _, id := range in.Rules {
		if in.Device.RuleIncomplete(id) {
			return ""
		}
		t, ok := in.Targets[id]
		if !ok {
			continue
		}
		if !permits(in, dialect, t.ACL, t.ManagementSource) {
			return ""
		}
		acl := nodeAt(in, in.Posture.ACLs[t.ACL].Line)
		if acl == nil {
			return ""
		}
		for other := range in.Posture.Config.Root().Children() {
			if other.Line().Number == acl.Line().Number {
				continue
			}
			header := token.Split(other.Text())
			if (header.At(0) == "acl" || header.Prefix("ip", "access-list") || header.At(0) == "access-list") && slices.Contains(header, t.ACL) {
				return ""
			}
		}
		h := evidence.NewHasher("baseline/remediation/source-acl/v1").String("dialect", dialect).String("source", t.ManagementSource).String("header", acl.Text())
		for child := range acl.Walk() {
			if child.Parent() == nil || child.Parent().Line().Number != acl.Line().Number {
				return ""
			}
			h.String("entry", child.Text())
		}
		return h.Sum()
	}
	return ""
}
