package operator

import (
	"cmp"
	"context"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"
	"github.com/gatework/baseline/vendors"
)

func modelOperation(s scope, decode func(context.Context, replay.Request) (replay.Page[baselineRow], error)) op.Operation {
	return replay.Model("baseline", "按批次读取一台设备的 NAC、接口、认证绑定、管理服务、配置覆盖及已保存的合规结论。不重跑当前策略。",
		s.environment, s.bound, []string{"nac", "interfaces", "bindings", "services", "coverage", "compliance"}, decode)
}

// The wire types whitelist facts that can be shared without serializing the
// source configuration, names, comments, arbitrary rule details or secrets.
type baselineRow struct {
	ObservationID string             `json:"observation_id"`
	ObservedAt    time.Time          `json:"observed_at"`
	Facet         evidence.Dimension `json:"facet"`
	Status        evidence.Status    `json:"status"`
	Dialect       string             `json:"dialect,omitempty"`
	NAC           *nacFact           `json:"nac,omitempty"`
	Interface     *interfaceFact     `json:"interface,omitempty"`
	Binding       *bindingFact       `json:"binding,omitempty"`
	Service       *serviceFact       `json:"service,omitempty"`
	Compliance    *complianceFact    `json:"compliance,omitempty"`
}

type nacFact struct {
	WiredRole      baseline.WiredRole `json:"wired_role,omitempty"`
	Dot1X          *bool              `json:"dot1x"`
	MACAuth        bool               `json:"mac_auth"`
	PortSecurity   bool               `json:"port_security"`
	ActiveBindings int                `json:"active_bindings"`
	GlobalLine     int                `json:"global_line,omitempty"`
}

type interfaceFact struct {
	Object       string                 `json:"object_key,omitempty"`
	Line         int                    `json:"line,omitempty"`
	Kind         baseline.InterfaceKind `json:"kind"`
	Mode         baseline.PortMode      `json:"mode,omitempty"`
	Shutdown     bool                   `json:"shutdown"`
	ShutdownLine int                    `json:"shutdown_line,omitempty"`
	Dot1X        bool                   `json:"dot1x"`
	MACAuth      bool                   `json:"mac_auth"`
	Control      baseline.PortControl   `json:"control,omitempty"`
	Member       bool                   `json:"aggregate_member"`
	Enforcement  baseline.AggregateAuth `json:"enforcement,omitempty"`
	Dot1XLine    int                    `json:"dot1x_line,omitempty"`
	MACAuthLine  int                    `json:"mac_auth_line,omitempty"`
}

type bindingFact struct {
	Kind             string `json:"kind"`
	Method           string `json:"method,omitempty"`
	DomainConfigured bool   `json:"domain_configured"`
	Line             int    `json:"line,omitempty"`
	EnableLine       int    `json:"enable_line,omitempty"`
	BindingLine      int    `json:"binding_line,omitempty"`
	InterfaceLine    int    `json:"interface_line,omitempty"`
}

type serviceFact struct {
	Service string `json:"service"`
	State   string `json:"state"`
	Line    int    `json:"line,omitempty"`
}

func baselineModel(ctx context.Context, req replay.Request) (replay.Page[baselineRow], error) {
	return projectModel(ctx, req, PublicRule)
}

func atomicModel(ctx context.Context, req replay.Request) (replay.Page[baselineRow], error) {
	return projectModel(ctx, req, exportedRule)
}

func projectModel(ctx context.Context, req replay.Request, name func(string) (string, error)) (replay.Page[baselineRow], error) {
	var page replay.Page[baselineRow]
	if err := ctx.Err(); err != nil {
		return page, err
	}
	output, id, gap := configurationOutput(req)
	if gap != "" {
		page.Gaps = []string{gap}
		return page, nil
	}
	base := baselineRow{ObservationID: id, ObservedAt: output.RecordedAt, Facet: "configuration", Status: evidence.StatusComplete}
	if req.Table == "compliance" {
		return savedCompliance(ctx, req, base, name)
	}
	ex, vendor, gap := extractConfiguration(ctx, req.Member.Device, output.Raw)
	if err := ctx.Err(); err != nil {
		return page, err
	}
	if gap != "" {
		page.Gaps = []string{gap}
	} else {
		base.Dialect = vendor
		page = configurationPage(req, base, ex)
	}
	page.Evidence = []string{id}
	return page, ctx.Err()
}

// configurationOutput accepts a single attested configuration, independently
// of which facts the caller intends to project.
func configurationOutput(req replay.Request) (output capture.Output, id, gap string) {
	if req.Member.Device.Validate() != nil || deviceKey(req.Member.Device) != req.DeviceKey {
		return capture.Output{}, "", "identity_mismatch"
	}
	c, ids, gaps := req.Select([]string{"running-config"})
	if len(gaps) != 0 {
		return capture.Output{}, "", gaps[0]
	}
	if len(ids) != 1 || len(c.Outputs) != 1 || !ConfigurationReceipt(req.Member.Receipt, c.Outputs[0].RecordedAt) {
		return capture.Output{}, "", "invalid_configuration_receipt"
	}
	if !ValidConfigurationBody(c.Outputs[0].Raw) {
		return capture.Output{}, "", "invalid_configuration"
	}
	return c.Outputs[0], ids[0], ""
}

// ValidConfigurationBody checks the minimum text contract for replaying a
// stored assessment. It does not assert dialect or policy compliance.
func ValidConfigurationBody(raw string) bool {
	return utf8.ValidString(raw) && strings.TrimSpace(raw) != ""
}

// ConfigurationReceipt verifies a single persisted running configuration.
// Callers must also verify the command bytes against the capture.
func ConfigurationReceipt(r cache.Receipt, at time.Time) bool {
	if len(r.Dimensions) != 1 || !r.Stored || r.IdentityConflict() || r.Failure != "" || r.StorageFailure != "" || r.CloseFailure != "" || r.Source == cache.SourceFallback || at.IsZero() {
		return false
	}
	d := r.Dimensions[0]
	return d.Dimension == "configuration" && d.Status.Complete() && d.Source == r.Source && d.ObservedAt.Equal(at) &&
		d.MatchesCommand("running-config") && d.Commands[0].Failure == ""
}

// Two known inventory keys must agree before applying vendor defaults. Use
// the same registry as the caller, including any explicit assessment aliases.
// An unknown key leaves the ordinary platform or text fallback available.
func dialectConflict(reg *vendors.Registry, d device.Device) bool {
	if d.Vendor == "" || d.Platform == "" {
		return false
	}
	vendor, knownVendor := reg.For(device.Device{Vendor: d.Vendor}, "")
	platform, knownPlatform := reg.For(device.Device{Platform: d.Platform}, "")
	return knownVendor && knownPlatform && vendor.Vendor() != platform.Vendor()
}

// Read the built-in dialect without consulting the current inventory or policy.
func extractConfiguration(ctx context.Context, d device.Device, raw string) (baseline.Extraction, string, string) {
	var empty baseline.Extraction
	reg := vendors.New(nil)
	if dialectConflict(reg, d) {
		return empty, "", "conflicting_dialect"
	}
	adapter, ok := reg.For(d, raw)
	if !ok {
		return empty, "", "unsupported_dialect"
	}
	doc, err := config.Parse(ctx, raw, adapter.Dialect(), parse.Limits{})
	if err != nil {
		return empty, "", cmp.Or(string(capture.ParseFailure(err)), "configuration_parse_failed")
	}
	ex, err := adapter.Extract(ctx, d, doc)
	if err != nil || ex.Posture == nil {
		return empty, "", cmp.Or(string(capture.ParseFailure(err)), "configuration_extract_failed")
	}
	return ex, adapter.Vendor(), ""
}

func configurationPage(req replay.Request, base baselineRow, ex baseline.Extraction) replay.Page[baselineRow] {
	if req.Table == "coverage" {
		var page replay.Page[baselineRow]
		for _, facet := range baseline.Facets() {
			row := base
			row.Facet, row.Status = facet, ex.Coverage.Status(facet)
			if !row.Status.Complete() && row.Status != evidence.StatusUnsupported {
				page.Gaps = append(page.Gaps, "incomplete_"+string(facet))
			}
			page.Add(req, row)
		}
		return page
	}
	facet := baseline.FacetNAC
	switch req.Table {
	case "interfaces":
		facet = baseline.FacetInterface
	case "services":
		facet = baseline.FacetService
	}
	base.Facet, base.Status = facet, ex.Coverage.Status(facet)
	if !base.Status.Complete() {
		return replay.Page[baselineRow]{Gaps: []string{"facet_" + base.Status.String()}}
	}
	p := ex.Posture
	switch req.Table {
	case "nac":
		n := p.NAC
		base.NAC = &nacFact{WiredRole: n.Wired, MACAuth: n.MACAuth, PortSecurity: n.PortSecurity, ActiveBindings: len(n.DomainBindings()), GlobalLine: n.Dot1xLine}
		if !n.Dot1xUnknown {
			base.NAC.Dot1X = &n.Dot1x
		}
		return replay.Paginate(req, []baselineRow{base})
	case "services":
		return servicePage(req, base, p.Services)
	case "interfaces":
		if !ex.Coverage.Complete(baseline.FacetNAC) {
			return replay.Page[baselineRow]{Gaps: []string{"incomplete_nac"}}
		}
		return interfacePage(req, base, p.Interfaces)
	case "bindings":
		return bindingPage(req, base, p)
	}
	return replay.Page[baselineRow]{Gaps: []string{"unsupported_table"}}
}

func interfacePage(req replay.Request, base baselineRow, ports []baseline.Interface) replay.Page[baselineRow] {
	part := replay.Paginate(req, ports)
	page := replay.Page[baselineRow]{Total: part.Total, Rows: make([]baselineRow, 0, len(part.Rows))}
	names := profiles.Interfaces()
	index := make(map[string]*baseline.Interface, len(part.Rows))
	for _, p := range part.Rows {
		index[names.Key(p.Name)] = nil
	}
	indexInterfaces(index, ports)
	for _, p := range part.Rows {
		row := base
		row.Interface = &interfaceFact{
			Line: p.Line, Kind: p.Kind, Mode: p.Mode, Shutdown: p.Shutdown, ShutdownLine: p.ShutdownLine,
			Dot1X: p.Dot1x, MACAuth: p.MACAuth, Control: p.Control, Member: p.Member,
			Enforcement: p.Aggregation, Dot1XLine: p.Dot1xLine, MACAuthLine: p.MACAuthLine,
		}
		if index[names.Key(p.Name)] != nil {
			row.Interface.Object = interfaceObject(&req, p.Name)
		} else {
			page.Gaps = []string{"unresolved_interface"}
		}
		page.Rows = append(page.Rows, row)
	}
	return page
}

func interfaceObject(req *replay.Request, name string) string {
	return objectID(req.Ref.Environment, req.DeviceKey, report.ObjectKey("interface", name))
}

// Index only the normalized names on this page. A second declaration under
// any alias invalidates the link, even if it falls on another page.
func indexInterfaces(index map[string]*baseline.Interface, ports []baseline.Interface) {
	if len(index) == 0 {
		return
	}
	names := profiles.Interfaces()
	for i := range ports {
		name := names.Key(ports[i].Name)
		seen, wanted := index[name]
		if !wanted {
			continue
		}
		if seen != nil || name == "" {
			delete(index, name)
		} else {
			index[name] = &ports[i]
		}
	}
}

func bindingPage(req replay.Request, base baselineRow, p *baseline.Posture) replay.Page[baselineRow] {
	part := replay.Paginate(req, p.NAC.DomainBindings())
	names := profiles.Interfaces()
	index := make(map[string]*baseline.Interface, len(part.Rows))
	for _, b := range part.Rows {
		index[names.Key(b.Binding)] = nil
	}
	indexInterfaces(index, p.Interfaces)
	page := replay.Page[baselineRow]{Total: part.Total}
	for _, b := range part.Rows {
		row := base
		item := bindingFact{Kind: "interface", DomainConfigured: b.Domain != "", Line: b.Line, EnableLine: b.EnableLine, BindingLine: b.BindingLine}
		switch port := index[names.Key(b.Binding)]; {
		case b.Binding == "global":
			item.Kind = "global"
		case strings.HasPrefix(b.Binding, "wlan service-template "):
			item.Kind = "wlan"
		case port != nil && port.Line > 0:
			item.InterfaceLine = port.Line
		default:
			page.Gaps = []string{"unresolved_interface"}
		}
		if b.Method == "dot1x" || b.Method == "mac" {
			item.Method = b.Method
		}
		row.Binding = &item
		page.Rows = append(page.Rows, row)
	}
	return page
}

func servicePage(req replay.Request, base baselineRow, s baseline.Services) replay.Page[baselineRow] {
	var rows []baselineRow
	for _, pair := range []struct {
		name    string
		service baseline.Service
	}{
		{"ssh", s.SSH}, {"sshv1", s.SSHv1}, {"telnet", s.Telnet}, {"http", s.HTTP}, {"https", s.HTTPS}, {"netconf", s.NETCONF},
	} {
		row := base
		state := pair.service.State.String()
		if state == "" {
			state = "unknown"
		}
		row.Service = &serviceFact{Service: pair.name, State: state, Line: pair.service.Line}
		rows = append(rows, row)
	}
	return replay.Paginate(req, rows)
}
