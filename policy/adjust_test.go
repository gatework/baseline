package policy

import (
	"bytes"
	"reflect"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/device"
)

func TestScopedParametersPreserveOtherRulesAndSites(t *testing.T) {
	t.Parallel()
	raw := []byte(`vars:
  servers:
    by: site
    values: {LAB1: [192.0.2.1], LAB2: [192.0.2.2]}
layers:
  - name: default
    checks:
      ntp.servers:
        params:
          servers: "${servers}"
          min: 3
      line.idle_timeout: {params: {max_minutes: 7}}
  - name: specific
    scope: [site=LAB1]
    except: [id=leaf99]
    checks: {ntp.servers: {severity: high}}
waivers: [{id: W1, reason: test, owner: lab, expires: "2099-02-28", checks: [ntp.servers]}]
`)
	updated, err := WithScopedParameters(raw, "site=LAB1", "ntp.servers", `{"servers":["192.0.2.9","192.0.2.10"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(updated, []byte("waivers:")) {
		t.Fatal("lost waivers")
	}
	before, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	after, err := Decode(updated)
	if err != nil {
		t.Fatal(err)
	}
	for _, site := range []string{"LAB1", "LAB2"} {
		d := device.Device{Site: site}
		ids := []assess.RuleID{"ntp.servers", "line.idle_timeout"}
		want, err := before.Resolve(d, time.Time{}, ids)
		if err != nil {
			t.Fatal(err)
		}
		got, err := after.Resolve(d, time.Time{}, ids)
		if err != nil {
			t.Fatal(err)
		}
		if site == "LAB1" {
			want.Policy.Rules["ntp.servers"].Params["servers"] = []any{"192.0.2.9", "192.0.2.10"}
		}
		if !reflect.DeepEqual(want.Policy, got.Policy) || !reflect.DeepEqual(want.waivers, got.waivers) {
			t.Fatalf("%s expected %+v got %+v", site, want, got)
		}
	}
}

func TestScopedParametersRejectAmbiguousChanges(t *testing.T) {
	t.Parallel()
	for _, scope := range []string{"site=", "site=*", "site=LAB1,id=a", "site=LAB1 site=LAB2", "site=X|site=Y", "id=a\n", "vendor=h3c", ""} {
		if ExactScope(scope) {
			t.Errorf("accepted scope %q", scope)
		}
	}
	for _, raw := range []string{`{}`, `null`, `{"min":1}{}`, `{"min":2,"min":1}`, `{"min":null}`, `{"servers":[null]}`, `{"servers":["${site}"]}`, `{"servers":{"0":"x"}}`} {
		if _, err := LiteralParameters(raw); err == nil {
			t.Errorf("accepted parameters %q", raw)
		}
	}
}
