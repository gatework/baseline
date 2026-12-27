package repairvendor

import (
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline/remediate"
)

func TestQualificationRequiresEachExactStage(t *testing.T) {
	t.Parallel()
	d := device.Device{Platform: "cisco_ios", Vendor: "ios", Model: "lab-device", Version: "17.2"}
	key := writeKey{"cisco_ios", "lab-device", "17.2", "ntp.servers", "configure_targets"}
	q := registry{key: evidence.DigestString("only this lab result")}
	ids := []assess.RuleID{key.rule}
	stages := []remediate.Stage{{Name: key.stage}}
	trials := q.trials(key.platform, key.rule)
	if len(trials) != 1 || trials[0].Proof != q[key] || len(q.trials("cisco_xe", key.rule)) != 0 || len(q.trials(key.platform, "logging.hosts")) != 0 {
		t.Fatal("capability leaked to another platform or rule")
	}
	proof := q.match(d, d.Version, ids, stages)
	if proof == "" || qualifications().match(d, d.Version, ids, stages) != "" {
		t.Fatal("test grant or release isolation failed")
	}
	for _, edit := range []func(*device.Device){
		func(d *device.Device) { d.Platform = "cisco_xe" },
		func(d *device.Device) { d.Model += "-other" },
		func(d *device.Device) { d.Version += ".1" },
		func(d *device.Device) { d.Vendor = "centec" },
	} {
		other := d
		edit(&other)
		if q.match(other, other.Version, ids, stages) != "" {
			t.Fatal("mismatched identity inherited a qualification")
		}
	}
	if q.match(d, "17.3", ids, stages) != "" || q.match(d, d.Version, append(ids, "logging.hosts"), stages) != "" || q.match(d, d.Version, ids, append(stages, remediate.Stage{Name: "retire_targets"})) != "" {
		t.Fatal("unreviewed version, rule or stage qualified")
	}
	q[key] = evidence.DigestString("lab result replaced")
	if q.match(d, d.Version, ids, stages) == proof {
		t.Fatal("lab evidence did not bind plan")
	}
}
