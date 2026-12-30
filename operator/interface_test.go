package operator

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/baseline"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/store/environment"
)

func TestInspectInterfacePinnedMember(t *testing.T) {
	req := configRequest(t, "remediate/campus.txt")
	saveConfig(t, &req)
	m, err := environment.PinnedMember(t.Context(), req.Path, req.Ref, req.DeviceKey)
	if err != nil {
		t.Fatal(err)
	}
	req = replay.Request{Member: m.Member, Ref: req.Ref, DeviceKey: req.DeviceKey}
	got, gap, err := InspectInterface(t.Context(), req, "GE1/0/2")
	if err != nil || gap != "" || got.Kind != baseline.InterfacePhysical || !got.Shutdown || got.Line != 16 || got.ShutdownLine != 18 ||
		got.ObservationID != environment.ObservationID(req.Ref.ID, req.DeviceKey, 0) ||
		!got.ObservedAt.Equal(m.Capture.Outputs[0].RecordedAt) || !evidence.Digest(got.ObjectKey).Valid() {
		t.Fatalf("observation %+v, gap %q, err %v", got, gap, err)
	}
	req.Table, req.Offset, req.Limit = "interfaces", 1, 1
	page, err := atomicModel(t.Context(), req)
	if err != nil || len(page.Rows) != 1 || page.Rows[0].Interface.Object != got.ObjectKey {
		t.Fatalf("alias changed model identity %+v, %v", page, err)
	}
}

func interfaceRequest(t *testing.T, replace string) replay.Request {
	t.Helper()
	req := configRequest(t, "remediate/campus.txt")
	out := &req.Member.Capture.Outputs[0]
	out.Raw = strings.Replace(out.Raw, " shutdown", replace, 1)
	req.Member.Receipt.Dimensions[0].Commands[0].Digest = out.Digest()
	return req
}

func TestInspectInterfaceIndependentCoverage(t *testing.T) {
	t.Parallel()
	req := interfaceRequest(t, " undo shutdown\n dot1x port-control unknown")
	req.Table = "interfaces"
	page, err := atomicModel(t.Context(), req)
	if err != nil || !slices.Equal(page.Gaps, []string{"incomplete_nac"}) {
		t.Fatalf("expected incomplete authentication facts %+v, %v", page, err)
	}
	got, gap, err := InspectInterface(t.Context(), req, "Gi1/0/2")
	if err != nil || gap != "" || got.Shutdown || got.ShutdownLine != 18 || got.Line != 16 {
		t.Fatalf("lost administrative evidence %+v, gap %q, err %v", got, gap, err)
	}
}

func TestInspectInterfaceAggregate(t *testing.T) {
	t.Parallel()
	req := interfaceRequest(t, " port link-aggregation group 10\n#\ninterface Bridge-Aggregation10\n shutdown")
	got, gap, err := InspectInterface(t.Context(), req, "BAGG10")
	if err != nil || gap != "" || got.Kind != baseline.InterfaceAggregate || !got.Shutdown || got.ShutdownLine != 21 {
		t.Fatalf("aggregate %+v, gap %q, err %v", got, gap, err)
	}
	member, gap, err := InspectInterface(t.Context(), req, "GE1/0/2")
	if err != nil || gap != "" || member.Kind != baseline.InterfacePhysical || member.Shutdown || member.ObjectKey == got.ObjectKey {
		t.Fatalf("member confused with aggregate %+v, gap %q, err %v", member, gap, err)
	}
}

func TestInspectInterfaceGaps(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		update func(*replay.Request)
		gap    string
	}{
		{"missing", func(r *replay.Request) { r.Member.Capture.Outputs = nil }, "receipt_unverified"},
		{"wrong device", func(r *replay.Request) { r.Member.Device.ID = "other" }, "identity_mismatch"},
		{"wrong key", func(r *replay.Request) { r.DeviceKey = string(evidence.DigestString("other")) }, "identity_mismatch"},
		{"conflicting identity", func(r *replay.Request) { r.Member.Receipt.Identity = cache.IdentityMismatch }, "identity_mismatch"},
		{"tampered command", func(r *replay.Request) { r.Member.Capture.Outputs[0].Raw += "\n" }, "receipt_unverified"},
		{"unpersisted", func(r *replay.Request) { r.Member.Receipt.Stored = false }, "invalid_configuration_receipt"},
		{"fallback", func(r *replay.Request) {
			m := &r.Member.Receipt
			m.Source, m.Dimensions[0].Source, m.Dimensions[0].Commands[0].Source = cache.SourceFallback, cache.SourceFallback, cache.SourceFallback
		}, "fallback_evidence"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := configRequest(t, "remediate/campus.txt")
			tc.update(&req)
			assertInterfaceGap(t, req, "Gi1/0/2", tc.gap)
		})
	}
}

func TestInspectInterfaceCannotInferConfiguration(t *testing.T) {
	t.Parallel()
	assertInterfaceGap(t, configRequest(t, "remediate/campus.txt"), "Gi1/0/9", "interface_not_found")
	assertInterfaceGap(t, interfaceRequest(t, " port link-type invalid"), "Gi1/0/2", "facet_partial")
	assertInterfaceGap(t, interfaceRequest(t, " shutdown\n#\ninterface Gi1/0/2"), "GE1/0/2", "ambiguous_interface")
}

func assertInterfaceGap(t *testing.T, req replay.Request, port, want string) {
	t.Helper()
	got, gap, err := InspectInterface(t.Context(), req, port)
	if got != (InterfaceObservation{}) || gap != want || err != nil {
		t.Fatalf("expected %q, got %+v, gap %q, err %v", want, got, gap, err)
	}
}

func TestInspectInterfaceRequiresScopedRequest(t *testing.T) {
	t.Parallel()
	req := configRequest(t, "remediate/campus.txt")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, gap, err := InspectInterface(ctx, req, "Gi1/0/2"); gap != "" || !errors.Is(err, context.Canceled) {
		t.Errorf("canceled request returned %q, %v", gap, err)
	}
	if _, _, err := InspectInterface(t.Context(), req, "Gi1/0/2\n"); !errors.Is(err, op.ErrArguments) {
		t.Errorf("invalid port accepted %v", err)
	}
	req.Ref.Module = "swtele"
	if _, _, err := InspectInterface(t.Context(), req, "Gi1/0/2"); !errors.Is(err, op.ErrArguments) {
		t.Errorf("wrong module accepted %v", err)
	}
}

func TestResolvePortObject(t *testing.T) {
	t.Parallel()
	req := configRequest(t, "remediate/campus.txt")
	o, gap, err := InspectInterface(t.Context(), req, "GE1/0/2")
	if err != nil || gap != "" {
		t.Fatalf("config: %s %v", gap, err)
	}
	key := InterfaceObservation{ObjectKey: o.ObjectKey}
	port, gap, err := key.ResolvePort(t.Context(), req)
	if err != nil || gap != "" || port != "GigabitEthernet1/0/2" {
		t.Fatalf("unresolved port %q %s %v", port, gap, err)
	}
	for _, tc := range []struct {
		name    string
		prepare func(*testing.T, *replay.Request)
		gap     string
	}{
		{"other environment", func(_ *testing.T, r *replay.Request) { r.Ref.Environment = "other" }, "interface_not_found"},
		{"other device", func(_ *testing.T, r *replay.Request) { r.DeviceKey = string(evidence.DigestString("other")) }, "identity_mismatch"},
		{"conflicting alias", func(t *testing.T, r *replay.Request) {
			t.Helper()
			*r = interfaceRequest(t, " shutdown\n#\ninterface Gi1/0/2")
		}, "ambiguous_interface"},
		{"bad receipt", func(_ *testing.T, r *replay.Request) { r.Member.Capture.Outputs = nil }, "receipt_unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			candidate := req
			tc.prepare(t, &candidate)
			if port, gap, err := key.ResolvePort(t.Context(), candidate); err != nil || gap != tc.gap || port != "" {
				t.Fatalf("port: %q %s %v", port, gap, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := key.ResolvePort(ctx, req); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, _, err := (InterfaceObservation{}).ResolvePort(t.Context(), req); !errors.Is(err, op.ErrArguments) {
		t.Fatal(err)
	}
}
