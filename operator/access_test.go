package operator

import (
	"slices"
	"testing"

	"github.com/gatework/baseline"
	"github.com/gatework/netops/v2/operator/replay"
)

func TestInspectAccessBindings(t *testing.T) {
	t.Parallel()
	const config = `#
 dot1x
 mac-authentication
 dot1x mandatory-domain dot-global
 mac-authentication domain mac-global
#
interface GigabitEthernet1/0/1
 dot1x
 mac-authentication
 dot1x mandatory-domain dot-override
#
interface GigabitEthernet1/0/2
 dot1x
 mac-authentication
 mac-authentication domain mac-override
#
interface GigabitEthernet1/0/3
 dot1x
 mac-authentication
 shutdown
#
interface GigabitEthernet1/0/4
 dot1x
 dot1x port-control authorized-force
#
return
`
	req := inspectionRequest(t, "h3c", config)
	for _, tc := range []struct {
		port     string
		bindings []AccessBinding
		shutdown bool
		control  baseline.PortControl
	}{
		{"Gi1/0/1", []AccessBinding{{Method: "dot1x", DomainConfigured: true, Line: 10}, {Method: "mac", DomainConfigured: true, Inherited: true, Line: 5}}, false, baseline.ControlAuto},
		{"GE1/0/2", []AccessBinding{{Method: "dot1x", DomainConfigured: true, Inherited: true, Line: 4}, {Method: "mac", DomainConfigured: true, Line: 15}}, false, baseline.ControlAuto},
		{"GE1/0/3", nil, true, baseline.ControlAuto},
		{"GE1/0/4", nil, false, baseline.ControlBypass},
	} {
		got, gap, err := InspectAccess(t.Context(), req, tc.port)
		if err != nil || gap != "" || !got.GlobalDot1X || got.GlobalMACAuth == nil || !*got.GlobalMACAuth || got.GlobalMACAuthLine != 3 ||
			!got.Dot1X || !slices.Equal(got.Bindings, tc.bindings) || got.Bindings == nil || got.Shutdown != tc.shutdown || got.Control != tc.control {
			t.Fatalf("%s got %+v, gap %q, err %v", tc.port, got, gap, err)
		}
		assertInspectionProjection(t, got, "-global", "-override", "Ethernet", "mandatory-domain")
	}
}

func TestInspectAccessGlobalAndLocal(t *testing.T) {
	t.Parallel()
	req := inspectionRequest(t, "h3c", "#\ninterface GigabitEthernet1/0/1\n dot1x\n mac-authentication\n#\nreturn\n")
	a, gap, err := InspectAccess(t.Context(), req, "GE1/0/1")
	if err != nil || gap != "" || a.GlobalDot1X || a.GlobalMACAuth == nil || *a.GlobalMACAuth || !a.Dot1X || !a.MACAuth || len(a.Bindings) != 0 {
		t.Fatalf("global disabled got %+v, gap %q, err %v", a, gap, err)
	}
	req = inspectionRequest(t, "h3c", "#\n port-security enable\n#\ninterface GigabitEthernet1/0/1\n port-security port-mode userlogin-secure-or-mac\n#\nreturn\n")
	a, gap, err = InspectAccess(t.Context(), req, "GE1/0/1")
	if err != nil || gap != "" || !a.PortSecurity || !a.GlobalDot1X || a.GlobalMACAuth == nil || !*a.GlobalMACAuth ||
		!a.Dot1X || !a.MACAuth || a.Dot1XLine != 5 || a.MACAuthLine != 5 || len(a.Bindings) != 2 || a.Bindings[0].DomainConfigured || a.Bindings[1].DomainConfigured {
		t.Fatalf("port security got %+v, gap %q, err %v", a, gap, err)
	}
}

func TestInspectAccessIOS(t *testing.T) {
	t.Parallel()
	const raw = "hostname lab\ndot1x system-auth-control\ninterface GigabitEthernet1/0/1\n switchport mode access\n authentication port-control auto\n dot1x pae authenticator\n mab\n"
	req := inspectionRequest(t, "ios", raw+"!\nntp server key\nend\n")
	got, gap, err := InspectAccess(t.Context(), req, "Gi1/0/1")
	if err != nil || gap != "" || !got.GlobalDot1X || got.GlobalMACAuth != nil || !got.MACAuth || !got.Dot1X || got.MACAuthLine != 7 ||
		got.Control != baseline.ControlAuto || got.ControlLine != 5 || got.Dot1XLine != 6 || got.GlobalLine != 2 || len(got.Bindings) != 0 {
		t.Fatalf("IOS access %+v, gap %q, err %v", got, gap, err)
	}
	req = inspectionRequest(t, "ios", raw+" service-policy type control subscriber subscriber-name\n!\nend\n")
	assertAccessGap(t, req, "Gi1/0/1", "unknown_access_control")
}

func TestInspectAccessGaps(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ setting, gap string }{
		{" dot1x port-control unknown", "facet_partial"},
		{" port link-type invalid", "facet_partial"},
		{" shutdown\n#\ninterface Gi1/0/2", "ambiguous_interface"},
		{" port link-type trunk", "unsupported_access_port"},
		{" port link-mode route", "unsupported_access_port"},
		{" port link-aggregation group 10\n#\ninterface Bridge-Aggregation10", "unsupported_access_port"},
	} {
		assertAccessGap(t, interfaceRequest(t, tc.setting), "GE1/0/2", tc.gap)
	}
	assertAccessGap(t, interfaceRequest(t, " shutdown"), "Gi1/0/9", "interface_not_found")
	assertAccessGap(t, inspectionRequest(t, "h3c_wireless", "#\ninterface GigabitEthernet1/0/1\n dot1x\n#\nreturn\n"), "GE1/0/1", "unsupported_access_port")
	assertAccessGap(t, inspectionRequest(t, "hillstone", "hostname lab\n"), "GE1/0/1", "facet_unsupported")
}

func assertAccessGap(t *testing.T, req replay.Request, port, want string) {
	t.Helper()
	got, gap, err := InspectAccess(t.Context(), req, port)
	if err != nil || gap != want || got.ObservationID != "" || got.ObjectKey != "" || got.Bindings != nil {
		t.Fatalf("expected %q got %+v, gap %q, err %v", want, got, gap, err)
	}
}

func TestInspectAccessIOSMethodOrder(t *testing.T) {
	t.Parallel()
	const header = "hostname lab\ndot1x system-auth-control\ninterface GigabitEthernet1/0/1\n switchport mode access\n authentication port-control auto\n"
	const methods = " dot1x pae authenticator\n mab\n"
	for _, tc := range []struct {
		name, body         string
		dot1x, mac         bool
		dot1xLine, macLine int
	}{
		{"dot1x only", methods + " authentication order dot1x\n", true, false, 6, 8},
		{"mab only", methods + " authentication order mab\n", false, true, 8, 7},
		{"order before methods", " authentication order dot1x\n" + methods, true, false, 7, 6},
		{"both", methods + " authentication order mab dot1x\n", true, true, 6, 7},
		{"order removed", methods + " authentication order dot1x\n no authentication order\n", true, true, 6, 7},
		{"order alone does not enable", " authentication order dot1x mab\n", false, false, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := inspectionRequest(t, "ios", header+tc.body+"!\nend\n")
			got, gap, err := InspectAccess(t.Context(), req, "Gi1/0/1")
			if err != nil || gap != "" || got.Dot1X != tc.dot1x || got.MACAuth != tc.mac || got.Dot1XLine != tc.dot1xLine || got.MACAuthLine != tc.macLine {
				t.Fatalf("unexpected method selection %+v, gap %q, err %v", got, gap, err)
			}
		})
	}
	for _, order := range []string{"", "dot1x dot1x", "mab unknown", "dot1x\n authentication order mab"} {
		req := inspectionRequest(t, "ios", header+methods+" authentication order "+order+"\n!\nend\n")
		assertAccessGap(t, req, "Gi1/0/1", "facet_partial")
	}
}
