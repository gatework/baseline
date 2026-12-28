package operator

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestInspectClockAssociations(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		platform, raw string
		enabled       bool
	}{
		{"ios", "hostname lab\nntp server 192.0.2.1\nntp peer 2001:db8::1 prefer\nend\n", true},
		{"nxos", "hostname lab\nntp server 192.0.2.1\nntp peer 2001:db8::1 prefer\n", true},
		{"h3c", "#\n ntp-service unicast-server 192.0.2.1\n ntp-service unicast-peer 2001:db8::1 priority\n undo ntp-service enable\n#\nreturn\n", false},
	} {
		t.Run(tc.platform, func(t *testing.T) {
			t.Parallel()
			req := inspectionRequest(t, tc.platform, tc.raw)
			c, gap, err := InspectClock(t.Context(), req)
			if err != nil || gap != "" || c.Enabled != tc.enabled || c.Servers != 1 || c.Peers != 1 || !slices.Equal(c.Lines, []int{2, 3}) {
				t.Fatalf("clock %+v, gap %q, err %v", c, gap, err)
			}
			assertSource(t, c, "::ffff:192.0.2.1", true, true)
			assertSource(t, c, "2001:db8::1", true, true)
			assertSource(t, c, "198.51.100.1", false, true)
			assertSource(t, c, "0.0.0.0", false, false)
			assertSource(t, c, "2001:db8::1%zone", false, false)
			wire := assertInspectionProjection(t, c, "192.0.", "2001:", "prefer", "priority", "ntp ")
			var public ClockObservation
			if err := json.Unmarshal(wire, &public); err != nil {
				t.Fatal(err)
			}
			assertSource(t, public, "192.0.2.1", false, false)
		})
	}
}

func assertSource(t *testing.T, c ClockObservation, source string, match, conclusive bool) {
	t.Helper()
	if got, ok := c.MatchSource(netip.MustParseAddr(source)); got != match || ok != conclusive {
		t.Fatalf("source %q got %v,%v, want %v,%v", source, got, ok, match, conclusive)
	}
}

func TestInspectClockUnresolvedSources(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"ntp server time.example.invalid", "ntp peer vrf lab 198.51.100.1"} {
		req := inspectionRequest(t, "ios", "hostname lab\nntp server 192.0.2.1\n"+raw+"\nend\n")
		c, gap, err := InspectClock(t.Context(), req)
		if err != nil || gap != "" {
			t.Fatalf("clock gap %q, err %v", gap, err)
		}
		assertSource(t, c, "192.0.2.1", true, true)
		assertSource(t, c, "198.51.100.1", false, false)
		assertInspectionProjection(t, c, "lab", "198.51.", "example.invalid")
	}
}

func TestInspectClockBoundedEvidence(t *testing.T) {
	t.Parallel()
	var raw strings.Builder
	raw.WriteString("hostname lab\n")
	for i := 1; i <= 100; i++ {
		fmt.Fprintf(&raw, "ntp server 192.0.2.%d\n", i)
	}
	c, gap, err := InspectClock(t.Context(), inspectionRequest(t, "ios", raw.String()))
	if err != nil || gap != "" || len(c.Lines) != 64 || !c.LinesTruncated || c.Servers != 100 {
		t.Fatalf("clock %+v, gap %q, err %v", c, gap, err)
	}
	assertSource(t, c, "192.0.2.100", true, true)
}

func TestInspectClockCoverage(t *testing.T) {
	t.Parallel()
	req := inspectionRequest(t, "ios", "hostname lab\nntp server 198.51.100.1\nntp peer key\nend\n")
	if c, gap, err := InspectClock(t.Context(), req); err != nil || gap != "facet_partial" || c.ObservationID != "" || c.Servers != 0 {
		t.Fatalf("partial clock %+v, gap %q, err %v", c, gap, err)
	}
	req = inspectionRequest(t, "ios", "hostname lab\nntp source\nend\n")
	c, gap, err := InspectClock(t.Context(), req)
	if err != nil || gap != "" || c.Enabled || c.Servers != 0 || c.Peers != 0 || c.Lines == nil {
		t.Fatalf("unrelated source interface gap %+v, gap %q, err %v", c, gap, err)
	}
	assertSource(t, c, "192.0.2.1", false, false)
}
