package operator

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/baseline"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator/replay"
)

func TestModelInterfaceMatchesFinding(t *testing.T) {
	t.Parallel()
	const text = "interface GigabitEthernet1/0/1\n switchport mode access\n"
	rep, posture := inspectIOS(t, text, 10, "iface.edge")
	r := assessmentRun{current: rep, posture: posture}
	r.Environment, r.Device = rep.Environment, deviceKey(rep.Devices[0].Device)
	view, err := r.project(t.Context(), "findings")
	if err != nil || len(view.risks) != 1 {
		t.Fatalf("findings %+v, %v", view.risks, err)
	}
	// A second batch with a shifted declaration must still identify the
	// finding from the first assessment.
	req := configRequest(t, "remediate/campus.txt")
	req.Table, req.Limit = "interfaces", 1
	got, err := atomicModel(t.Context(), req)
	if err != nil || len(got.Gaps) != 0 || len(got.Rows) != 1 || got.Rows[0].Interface == nil {
		t.Fatalf("model %+v, %v", got, err)
	}
	_, moved := inspectIOS(t, "!\n"+text, 20, "iface.edge")
	req.DeviceKey = r.Device
	page := interfacePage(req, baselineRow{}, moved.Interfaces)
	if len(page.Rows) != 1 || page.Rows[0].Interface.Object != view.risks[0].Object || page.Rows[0].Interface.Line == view.risks[0].Line {
		t.Fatalf("interface disconnected from finding %+v", page)
	}
	if page.Rows[0].Interface.Object == got.Rows[0].Interface.Object {
		t.Fatal("same port name on different devices shared an identity")
	}
	req.Ref.Environment = "other"
	other := interfacePage(req, baselineRow{}, moved.Interfaces)
	if other.Rows[0].Interface.Object == page.Rows[0].Interface.Object {
		t.Fatal("object identity crossed environment boundary")
	}
}

func TestModelInterfaceShutdownEvidence(t *testing.T) {
	t.Parallel()
	req := configRequest(t, "remediate/campus.txt")
	req.Table, req.Limit, req.Offset = "interfaces", 1, 1
	page, err := atomicModel(t.Context(), req)
	if err != nil || len(page.Gaps) != 0 || len(page.Rows) != 1 || page.Total != 2 {
		t.Fatalf("interfaces %+v, %v", page, err)
	}
	row := page.Rows[0]
	if row.Facet != baseline.FacetInterface || !row.Status.Complete() || !slices.Equal(page.Evidence, []string{row.ObservationID}) {
		t.Fatalf("incomplete evidence %+v", page)
	}
	f := row.Interface
	if f == nil || !evidence.Digest(f.Object).Valid() || f.Line != 16 || !f.Shutdown || f.ShutdownLine != 18 {
		t.Fatalf("wrong shutdown evidence %+v", f)
	}
	b, err := json.Marshal(row)
	if err != nil || !strings.Contains(string(b), `"object_key":"`+f.Object+`"`) || !strings.Contains(string(b), `"shutdown_line":18`) || strings.Contains(string(b), "GigabitEthernet") {
		t.Fatalf("invalid interface projection %v", err)
	}
	req.Offset = 0
	first, err := baselineModel(t.Context(), req)
	if err != nil || len(first.Rows) != 1 || first.Rows[0].Interface == nil {
		t.Fatalf("first page %+v, %v", first, err)
	}
	if x := first.Rows[0].Interface; x.Object == f.Object || x.Shutdown || x.ShutdownLine != 0 {
		t.Fatalf("cross-port evidence %+v", x)
	}
}

func TestModelAmbiguousInterfaceHasNoObjectKey(t *testing.T) {
	t.Parallel()
	req := replay.Request{Limit: 1}
	for _, tc := range []struct {
		name  string
		ports []baseline.Interface
	}{
		{"blank name", []baseline.Interface{{Name: " ", Line: 4}}},
		{"repeated on next page", []baseline.Interface{{Name: "Gi1", Line: 4}, {Name: "Gi1", Line: 9}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := interfacePage(req, baselineRow{}, tc.ports)
			if !slices.Equal(p.Gaps, []string{"unresolved_interface"}) || len(p.Rows) != 1 || p.Rows[0].Interface.Object != "" {
				t.Fatalf("ambiguous interface identified %+v", p)
			}
		})
	}
}

func TestModelAliasConflictAcrossPages(t *testing.T) {
	t.Parallel()
	req := interfaceRequest(t, " shutdown\n#\ninterface Gi1/0/1")
	assertInterfaceGap(t, req, "GE1/0/1", "ambiguous_interface")
	req.Table, req.Limit = "interfaces", 1
	for _, offset := range []int{0, 1, 2} {
		req.Offset = offset
		page, err := atomicModel(t.Context(), req)
		if err != nil || len(page.Rows) != 1 || page.Total != 3 {
			t.Fatalf("page %d: %+v, %v", offset, page, err)
		}
		f := page.Rows[0].Interface
		if offset == 1 {
			if f.Object == "" || len(page.Gaps) != 0 {
				t.Errorf("unrelated interface lost its key %+v", f)
			}
		} else if f.Object != "" || !slices.Equal(page.Gaps, []string{"unresolved_interface"}) {
			t.Errorf("page %d linked an ambiguous interface %+v", offset, f)
		}
	}
	req.Table, req.Offset = "bindings", 0
	b, err := atomicModel(t.Context(), req)
	if err != nil || len(b.Rows) != 1 || b.Rows[0].Binding.InterfaceLine != 0 || !slices.Equal(b.Gaps, []string{"unresolved_interface"}) {
		t.Fatalf("binding linked an ambiguous interface %+v, %v", b, err)
	}
}

func TestModelBindingUsesUniqueInterface(t *testing.T) {
	t.Parallel()
	p := &baseline.Posture{
		Interfaces: []baseline.Interface{{Name: "GigabitEthernet1/0/1", Line: 5}, {Name: "Custom1", Line: 8}},
		NAC:        baseline.NAC{Bindings: []baseline.NACDomain{{Binding: "GE1/0/1"}, {Binding: "custom1"}, {Binding: "missing"}}},
	}
	got := bindingPage(replay.Request{Limit: 3}, baselineRow{}, p)
	if len(got.Rows) != 3 || !slices.Equal(got.Gaps, []string{"unresolved_interface"}) {
		t.Fatalf("unexpected bindings %+v", got)
	}
	for i, want := range []int{5, 8, 0} {
		if got.Rows[i].Binding.InterfaceLine != want {
			t.Errorf("binding %d linked line %d, want %d", i, got.Rows[i].Binding.InterfaceLine, want)
		}
	}
}
