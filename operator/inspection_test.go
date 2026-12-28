package operator

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/store/environment"
)

func inspectionRequest(t *testing.T, platform, raw string) replay.Request {
	t.Helper()
	req := configRequest(t, "remediate/campus.txt")
	req.Member.Device.Platform = platform
	req.Member.Receipt.Device = req.Member.Device
	req.DeviceKey = req.Member.Receipt.DeviceKey()
	out := &req.Member.Capture.Outputs[0]
	out.Raw = raw
	req.Member.Receipt.Dimensions[0].Commands[0].Digest = out.Digest()
	return req
}

func assertInspectionProjection(t *testing.T, v any, forbidden ...string) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range forbidden {
		if strings.Contains(string(b), text) {
			t.Fatalf("unexpected %q in observation %s", text, b)
		}
	}
	return b
}

func TestInspectClockAccessPinnedEvidence(t *testing.T) {
	req := configRequest(t, "remediate/campus.txt")
	saveConfig(t, &req)
	m, err := environment.PinnedMember(t.Context(), req.Path, req.Ref, req.DeviceKey)
	if err != nil {
		t.Fatal(err)
	}
	req.Member = m.Member
	clock, gap, err := InspectClock(t.Context(), req)
	if err != nil || gap != "" || !clock.Enabled || clock.EnabledLine != 20 || clock.Servers != 1 ||
		len(clock.Lines) != 1 || clock.Lines[0] != 21 || clock.ObservationID != environment.ObservationID(req.Ref.ID, req.DeviceKey, 0) ||
		!clock.ObservedAt.Equal(m.Capture.Outputs[0].RecordedAt) {
		t.Fatalf("clock %+v, gap %q, err %v", clock, gap, err)
	}
	port, gap, err := InspectInterface(t.Context(), req, "Gi1/0/1")
	if err != nil || gap != "" {
		t.Fatalf("interface gap %q, err %v", gap, err)
	}
	access, gap, err := InspectAccess(t.Context(), req, "GE1/0/1")
	if err != nil || gap != "" || access.ObjectKey != port.ObjectKey || access.ObservationID != clock.ObservationID ||
		!access.ObservedAt.Equal(clock.ObservedAt) || !access.GlobalDot1X || access.GlobalLine != 8 || access.Line != 10 ||
		!access.Dot1X || access.Dot1XLine != 12 || access.MACAuth || access.GlobalMACAuth == nil || *access.GlobalMACAuth ||
		len(access.Bindings) != 1 || access.Bindings[0] != (AccessBinding{Method: "dot1x", DomainConfigured: true, Line: 13}) {
		t.Fatalf("access %+v, gap %q, err %v", access, gap, err)
	}
	assertInspectionProjection(t, access, "GigabitEthernet", "users", "EXAMPLEONLY", "192.0.", "198.51.", "LAB-EDGE")
	assertInspectionProjection(t, clock, "ntp-service", "198.51.", "LAB-EDGE", "EXAMPLEONLY")
}

func TestInspectClockAccessScope(t *testing.T) {
	t.Parallel()
	req := configRequest(t, "remediate/campus.txt")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, gap, err := InspectClock(ctx, req); gap != "" || !errors.Is(err, context.Canceled) {
		t.Fatalf("clock cancellation: %q, %v", gap, err)
	}
	if _, gap, err := InspectAccess(ctx, req, "GE1/0/2"); gap != "" || !errors.Is(err, context.Canceled) {
		t.Fatalf("access cancellation: %q, %v", gap, err)
	}
	if _, _, err := InspectAccess(t.Context(), req, "Gi1/0/2\n"); !errors.Is(err, op.ErrArguments) {
		t.Fatalf("invalid port returned %v", err)
	}
	req.Member.Capture.Outputs[0].Raw += "\n"
	if c, gap, err := InspectClock(t.Context(), req); gap != "receipt_unverified" || err != nil || c.ObservationID != "" {
		t.Fatalf("unverified clock accepted %+v, %q, %v", c, gap, err)
	}
	assertAccessGap(t, req, "Gi1/0/2", "receipt_unverified")
	req.Ref.Module = "swtele"
	if _, _, err := InspectClock(t.Context(), req); !errors.Is(err, op.ErrArguments) {
		t.Fatalf("invalid module returned %v", err)
	}
	if _, _, err := InspectAccess(t.Context(), req, "Gi1/0/2"); !errors.Is(err, op.ErrArguments) {
		t.Fatalf("invalid module returned %v", err)
	}
}
