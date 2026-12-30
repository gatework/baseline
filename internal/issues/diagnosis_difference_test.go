package issues_test

import (
	"testing"

	"github.com/gatework/baseline/internal/issues"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
)

func TestEndpointMeasurementDoesNotInferFromLegacyOrMalformedData(t *testing.T) {
	t.Parallel()
	f := assess.Finding{
		Rule: "logging.hosts", Expected: "192.0.2.1 port=514", Actual: "192.0.2.1 port=515",
		Detail: "private text", Fields: []evidence.Field{
			{Key: "problem", Value: "missing"}, {Key: "endpoint", Value: "192.0.2.1 port=514"},
		},
	}
	position := evidence.Field{Key: "endpoint_position", Value: "1"}
	count := evidence.Field{Key: "same_host_count", Value: "1"}
	port := evidence.Field{Key: "endpoint_difference", Value: "port"}
	for _, extra := range [][]evidence.Field{
		nil, {position}, {position, count},
		{position, count, port, port},
		{position, count, {Key: "endpoint_difference", Value: "private"}},
		{position, {Key: "same_host_count", Value: "2"}, port},
		{{Key: "endpoint_position", Value: "01"}, count, port},
		{position, count, port, f.Fields[1]},
	} {
		x := f
		x.Fields = append(x.Fields, extra...)
		got := issues.Measurement(x)
		if got == nil || got.Observed != "missing" || got.Endpoint != nil {
			t.Errorf("invalid evidence %+v admitted %+v", extra, got)
		}
	}
}

func TestAuthenticationMeasurementsRemainClosed(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		reason, want, got, expected, observed string
	}{
		{"", "eap", "chap", "policy_match", "mismatched"},
		{"missing", "EAP", "", "eap", "missing"},
		{"mismatched", "private", "private2", "policy_match", "mismatched"},
		{"mismatched", "eap", "private2", "eap", "mismatched"},
		{"mismatched", "eap", "PAP", "eap", "pap"},
		{"private", "eap", "chap", "policy_match", "mismatched"},
	} {
		f := assess.Finding{Rule: "nac.method", Expected: tc.want, Actual: tc.got}
		if tc.reason != "" {
			f.Fields = []evidence.Field{{Key: "reason", Value: tc.reason}}
		}
		got := issues.Measurement(f)
		if got == nil || got.Expected != tc.expected || got.Observed != tc.observed {
			t.Errorf("unexpected method measurement %+v for %+v", got, tc)
		}
	}
	old := issues.Measurement(assess.Finding{Rule: "nac.domain", Expected: "Private", Actual: "未配置"})
	if old == nil || old.Observed != "missing_or_mismatched" || old.BindingCount != 0 {
		t.Fatalf("inferred historical domain from display text: %+v", old)
	}
}
