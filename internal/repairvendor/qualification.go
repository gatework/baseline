package repairvendor

import (
	"cmp"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline/remediate"
)

// Only reviewed lab records belong here. Aliases establish read syntax,
// never an authorization to send a platform-specific command.
type writeKey struct {
	platform, model, version string
	rule                     assess.RuleID
	stage                    string
}
type registry map[writeKey]evidence.Digest

func qualifications() registry {
	// No hardware trials have been approved for this release.
	return registry{}
}

func devicePlatform(d device.Device) string {
	p := platform(cmp.Or(d.Platform, d.Vendor))
	if d.Vendor != "" && platform(d.Vendor) != p {
		return ""
	}
	return p
}

// match binds every rule and stage, including removal, to the exact lab
// record. A new record or a different combination invalidates old plans.
func (q registry) match(d device.Device, observed string, rules []assess.RuleID, stages []remediate.Stage) string {
	if d.Platform == "" || devicePlatform(d) == "" || strings.TrimSpace(d.Model) == "" || strings.TrimSpace(d.Version) == "" || (observed != "" && d.Version != observed) || len(rules) == 0 || len(stages) == 0 {
		return ""
	}
	h := evidence.NewHasher("baseline/write-qualification/v1")
	for _, id := range rules {
		for _, s := range stages {
			proof := q[writeKey{d.Platform, d.Model, d.Version, id, s.Name}]
			if !proof.Valid() {
				return ""
			}
			h.String("lab", string(proof)).String("rule", string(id)).String("stage", s.Name)
		}
	}
	return string(h.Sum())
}

// Qualified rechecks the reviewed device and actions against this release.
func Qualified(d remediate.DevicePlan, a remediate.Action) bool {
	return a.Qualification != "" && qualifications().match(d.Device, d.Version, a.Rules, a.Stages) == a.Qualification
}

// Qualification records a reviewed hardware trial for one rule and stage.
type Qualification struct {
	Model   string          `json:"model"`
	Version string          `json:"version"`
	Stage   string          `json:"stage"`
	Proof   evidence.Digest `json:"evidence_sha256"`
}

// Capability reports script support and the exact limits of any write trials.
// Only match can grant a device's complete set of stages.
func Capability(name string, rule assess.RuleID) (script bool, trials []Qualification) {
	status := scriptCapability(name, rule)
	if status == remediate.Ready {
		return true, qualifications().trials(name, rule)
	}
	return status == remediate.Manual, nil
}

func (q registry) trials(name string, rule assess.RuleID) []Qualification {
	var out []Qualification
	for k, proof := range q {
		if k.platform == name && k.rule == rule && proof.Valid() && strings.TrimSpace(k.model) != "" && strings.TrimSpace(k.version) != "" && k.stage != "" {
			out = append(out, Qualification{Model: k.model, Version: k.version, Stage: k.stage, Proof: proof})
		}
	}
	slices.SortFunc(out, func(a, b Qualification) int {
		return cmp.Or(cmp.Compare(a.Model, b.Model), cmp.Compare(a.Version, b.Version), cmp.Compare(a.Stage, b.Stage))
	})
	return out
}
