package policy_test

import (
	"testing"
	"time"

	"github.com/gatework/baseline/policy"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
)

func TestWinningParameterSources(t *testing.T) {
	t.Parallel()
	raw := []byte(`
vars:
  hosts:
    by: site
    values: {main: ["192.0.2.11", "192.0.2.12"]}
    default: ["192.0.2.13", "192.0.2.14"]
layers:
  - name: base
    checks:
      ntp.servers: {params: {min: 2, order: strict}}
  - name: region
    enable: [ntp.*]
    checks:
      ntp.servers: {severity: high, params: {servers: "${hosts}"}}
      nac.domain: {params: {domain: "${site}"}}
  - name: office
    scope: [hostname=SW01]
    checks:
      ntp.servers: {params: {order: primary}}
`)
	pol, err := policy.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if pol.Digest() != evidence.DigestOf(raw) {
		t.Fatal("lost policy version")
	}
	for _, tc := range []struct{ name, site, source, order string }{
		{"SW01", "main", "lookup", "office"},
		{"SW010", "annex", "lookup_default", "base"},
	} {
		r, err := pol.Resolve(device.Device{Name: tc.name, Site: tc.site}, time.Now(), known)
		if err != nil {
			t.Fatal(err)
		}
		const id = "ntp.servers"
		layers := r.ParamLayers[id]
		if layers["min"] != "base" || layers["servers"] != "region" || layers["order"] != tc.order ||
			r.SeverityBy[id] != "region" || r.EnabledBy[id] != "region" || r.ParamSources[id]["servers"] != tc.source ||
			r.ParamSources["nac.domain"]["domain"] != "variable" {
			t.Fatalf("%s sources %+v", tc.name, r)
		}
	}
}
