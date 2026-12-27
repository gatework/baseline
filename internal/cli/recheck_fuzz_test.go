package cli

import (
	"bytes"
	"testing"

	"github.com/gatework/netops/v2/device"
)

func FuzzReport(f *testing.F) {
	f.Add([]byte(`{"schema":"gatework.operation.v2","operation":"baseline.check","result_version":1,"status":"ok","result":{"schema_version":5,"devices":[],"checks":[{"id":"ntp.servers"}]}}`))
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
