package check

import (
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
)

// An exact association may be missing even though its host is present.
// Keep each comparison next to its endpoint field, without changing the
// endpoint key used for tracking. Never guess a pairing for ambiguous hosts.
func describeMissingEndpoints(f *assess.Finding, required []Endpoint, observed map[Endpoint]bool) {
	if len(f.Fields) == 0 || f.Fields[0].Key != "problem" || f.Fields[0].Value != string(ProblemMissing) {
		return
	}
	positions := make(map[string]int, len(required))
	for i, e := range required {
		positions[e.String()] = i
	}
	byHost := make(map[string][]Endpoint, len(observed))
	for e := range observed {
		byHost[e.Host] = append(byHost[e.Host], e)
	}
	fields := make([]evidence.Field, 0, len(f.Fields)*3)
	for _, field := range f.Fields {
		fields = append(fields, field)
		i, ok := positions[field.Value]
		if field.Key != "endpoint" || !ok {
			continue
		}
		want := required[i]
		peers := byHost[want.Host]
		fields = append(fields, evidence.Field{Key: "endpoint_position", Value: itoa(i + 1)},
			evidence.Field{Key: "same_host_count", Value: itoa(len(peers))})
		if len(peers) == 1 {
			fields = appendEndpointDifferences(fields, want, peers[0])
		}
	}
	f.Fields = fields
}

func appendEndpointDifferences(fields []evidence.Field, want, got Endpoint) []evidence.Field {
	if want.Port != got.Port {
		fields = append(fields, evidence.Field{Key: "endpoint_difference", Value: "port"})
	}
	if want.VRF != got.VRF {
		fields = append(fields, evidence.Field{Key: "endpoint_difference", Value: "vrf"})
	}
	if want.Source != got.Source {
		fields = append(fields, evidence.Field{Key: "endpoint_difference", Value: "source"})
	}
	return fields
}
