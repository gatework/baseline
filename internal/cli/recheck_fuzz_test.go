package cli

import (
	"bytes"
	"testing"

	"github.com/gatework/netops/device"
)

func FuzzReport(f *testing.F) {
	f.Add([]byte(`{"schema":"baseline.check.v1","result":{"schema_version":4,"devices":[],"checks":[{"id":"ntp.servers"}]}}`))
	f.Add([]byte(`{"result":{"policy_basis":"trial","policy_basis":"formal"}}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 1<<16 {
			return
		}
		r, err := decodeRecheckReport(t.Context(), bytes.NewReader(body), device.Selector{}, nil, &reportBinding{})
		if err == nil && (len(r.Checks) == 0 || r.PolicyBasis == policyTrial) {
			t.Fatal("invalid report accepted for recheck")
		}
	})
}
