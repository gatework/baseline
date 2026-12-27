package deploy

import (
	"testing"

	"github.com/gatework/netops/v2/change"
)

func BenchmarkCredentialRefs(b *testing.B) {
	p := testPlan()
	for _, d := range p.Devices {
		stage := &d.Actions[0].Stages[0]
		stage.Commands = change.Commands("set {{secret:current@2}}")
		stage.Rollback = change.Commands("restore {{secret:previous@1}}")
	}
	b.ReportAllocs()
	for b.Loop() {
		if len(credentialRefs(p)) != 2 {
			b.Fatal("missing reference")
		}
	}
}
