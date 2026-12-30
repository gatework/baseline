package comware_test

import (
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/baseline"
)

func TestTimezoneSecondPrecision(t *testing.T) {
	t.Parallel()
	ex := extract(t, "clock timezone TEST minus 00:00:30\n")
	if z := ex.Posture.Time.Timezone; !z.Set || z.Offset != -30*time.Second || z.Line != 1 {
		t.Fatalf("unexpected timezone: %+v", z)
	}
	for _, offset := range []string{"+00:00:30", "01:+0", "01:02:-0"} {
		ex := extract(t, "clock timezone TEST minus "+offset+"\n")
		if ex.Posture.Time.Timezone.Set || ex.Coverage.Status(baseline.FacetClock) != evidence.StatusPartial {
			t.Fatalf("accepted malformed offset %q", offset)
		}
	}
}
