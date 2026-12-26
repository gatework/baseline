package remediate

import (
	"encoding/json"
	"testing"
)

func FuzzPlan(f *testing.F) {
	f.Add([]byte(`{"schema":2,"devices":[]}`))
	f.Add([]byte(`{"schema":2,"devices":[{"actions":[{"status":"ready"}]}]}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 1<<16 {
			return
		}
		var p Plan
		if json.Unmarshal(body, &p) != nil {
			return
		}
		sum, err := p.checksum()
		if err != nil {
			return
		}
		p.Digest = sum
		if p.Validate() != nil {
			return
		}
		p.Snapshot += "x"
		if p.Validate() == nil {
			t.Fatal("tampered snapshot passed validation")
		}
	})
}
