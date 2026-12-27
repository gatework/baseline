package remediate

import (
	"testing"

	"github.com/gatework/baseline/report"
)

func TestUnevaluatedReceiptReasons(t *testing.T) {
	t.Parallel()
	for status, want := range map[report.Status]string{
		report.StatusIncomplete: "rule_incomplete", report.StatusError: "rule_error", report.StatusUnsupported: "rule_unsupported",
		report.StatusDisabled: "rule_disabled", "": "rule_unavailable", "other\ntext": "rule_unavailable",
	} {
		if got := unevaluatedReason(status); got != want {
			t.Errorf("%q: got %q, want %q", status, got, want)
		}
	}
}
