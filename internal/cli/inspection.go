package cli

import (
	"bufio"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/batch"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/report"
)

type explanation struct {
	portEvidenceComplete bool

	StandardDigest  evidence.Digest                        `json:"standard_sha256,omitempty"`
	Requirement     report.Requirement                     `json:"requirement"`
	SeverityBy      string                                 `json:"severity_by,omitempty"`
	ParamLayers     map[string]string                      `json:"param_layers,omitempty"`
	ParamSources    map[string]string                      `json:"param_sources,omitempty"`
	PolicyBasis     string                                 `json:"policy_basis,omitempty"`
	PolicyDigest    evidence.Digest                        `json:"policy_sha256,omitempty"`
	Environment     string                                 `json:"environment,omitempty"`
	SNMPVersions    []baseline.SNMPVersion                 `json:"snmp_versions,omitempty"`
	EnabledBy       string                                 `json:"enabled_by,omitempty"`
	Complete        bool                                   `json:"complete"`
	Reason          string                                 `json:"reason,omitempty"`
	Interface       string                                 `json:"interface,omitempty"`
	WiredDeployment *baseline.WiredDeployment              `json:"wired_deployment,omitempty"`
	PortAccess      *baseline.PortAssessment               `json:"port_access,omitempty"`
	Port            *baseline.PortDecision                 `json:"port,omitempty"`
	InspectedAt     time.Time                              `json:"inspected_at"`
	Issues          []evidence.Issue                       `json:"issues,omitempty"`
	Actual          *[]string                              `json:"actual,omitempty"`
	Check           report.Check                           `json:"check"`
	Device          device.Device                          `json:"device"`
	Enabled         bool                                   `json:"enabled"`
	Severity        assess.Severity                        `json:"severity"`
	Params          map[string]any                         `json:"params"`
	Layers          []string                               `json:"layers,omitempty"`
	ExpiredWaivers  []string                               `json:"expired_waivers,omitempty"`
	Status          report.Status                          `json:"status"`
	Outcome         assess.RuleOutcome                     `json:"outcome"`
	Source          report.Source                          `json:"source"`
	Error           string                                 `json:"error,omitempty"`
	Coverage        map[evidence.Dimension]evidence.Status `json:"coverage"`
	Objects         []report.Object                        `json:"objects,omitempty"`
	Results         []report.Result                        `json:"results"`
}

func explainDevice(c report.Check, d report.Device, at time.Time) explanation {
	x := explanation{Check: c, InspectedAt: at, Device: d.Device, Layers: d.Layers, Source: d.Source, Error: d.Error, ExpiredWaivers: d.ExpiredWaivers,
		Status: d.Status(c.ID), Coverage: map[evidence.Dimension]evidence.Status{}, Results: []report.Result{}}
	x.Objects, _ = d.ObjectsFor(c.ID)
	x.Enabled, x.Severity, x.Params = c.Effective(d)
	x.EnabledBy, x.SeverityBy = d.EnabledBy[c.ID], d.SeverityBy[c.ID]
	x.ParamLayers, x.ParamSources = d.ParamLayers[c.ID], d.ParamSources[c.ID]
	x.Requirement = c.Requirement(d)
	if actual, ok := d.Observed[c.ID]; ok {
		x.Actual = &actual
	}
	if c.ID == "snmp.v3_only" && len(d.SNMPVersions) > 0 {
		x.SNMPVersions = d.SNMPVersions
		versions := make([]string, 0, len(d.SNMPVersions))
		for _, v := range d.SNMPVersions {
			versions = append(versions, v.Version)
		}
		x.Actual = &versions
	}
	for _, dim := range c.Requires {
		x.Coverage[dim] = d.Coverage.Status(dim)
	}
	for _, o := range d.Rules {
		if o.Rule == c.ID {
			x.Outcome = o
			// Some policy parameters require more evidence than the
			// catalog's minimum, e.g. a complete endpoint identity.
			for _, dim := range o.Missing {
				x.Coverage[dim] = d.Coverage.Status(dim)
			}
			break
		}
	}
	x.applyCoverage(d)
	if !x.Complete {
		for _, issue := range d.Issues {
			if slices.ContainsFunc(issue.Fields, func(f evidence.Field) bool {
				_, relevant := x.Coverage[evidence.Dimension(f.Value)]
				return f.Key == "facet" && relevant
			}) {
				x.Issues = append(x.Issues, issue)
			}
		}
	}
	for _, res := range d.Results {
		if res.Finding.Rule == c.ID {
			x.Results = append(x.Results, res)
		}
	}
	return x
}

func (x *explanation) applyCoverage(d report.Device) {
	x.Complete = x.Status != report.StatusIncomplete && x.Status != report.StatusError
	if x.Outcome.State == assess.RuleRan && d.RuleIncomplete(x.Check.ID) {
		x.Complete = false
	}
	switch x.Check.ID {
	case "aaa.login_fallback":
		if d.Coverage.Status(baseline.FacetAAACommandAuthorization) == evidence.StatusPartial {
			x.Coverage[baseline.FacetAAACommandAuthorization] = evidence.StatusPartial
		}
	case "service.ssh_acl", "snmp.community_acl":
		dim := baseline.FacetSSHACLSources
		if x.Check.ID == "snmp.community_acl" {
			dim = baseline.FacetSNMPACLSources
		}
		if d.Coverage.Status(dim) == evidence.StatusPartial {
			x.Coverage[dim] = evidence.StatusPartial
		}
	case "nac.ports":
		x.WiredDeployment = d.WiredDeployment
		if x.Outcome.State != assess.RuleRan || d.Error != "" {
			return
		}
		if d.PortAccess == nil {
			x.Complete, x.Reason = false, "port_detail_unavailable"
			return
		}
		x.PortAccess, x.Reason = d.PortAccess, d.PortAccess.Reason
		x.portEvidenceComplete = d.PortEvidenceComplete()
		if !x.Complete && x.Reason == "" {
			x.Reason = "partial_config"
		}
		for _, dim := range []evidence.Dimension{baseline.FacetNAC, baseline.FacetInterface} {
			x.Coverage[dim] = d.Coverage.Status(dim)
		}
	case "nac.dot1x":
		x.applyWiredDeployment(d)
	case "line.vty_ssh_only":
		if d.Coverage.Status(baseline.FacetLine) == evidence.StatusPartial && x.Outcome.State != assess.RuleDisabled {
			x.Coverage[baseline.FacetLine] = evidence.StatusPartial
			x.Complete = false
		}
	}
}

func (x *explanation) applyWiredDeployment(d report.Device) {
	w := d.WiredDeployment
	x.WiredDeployment = w
	if w != nil && w.Configuration != "" {
		actual := []string{string(w.Configuration)}
		x.Actual = &actual
	}
	if x.Outcome.State != assess.RuleRan {
		return
	}
	if w == nil {
		switch d.Wired {
		case baseline.WiredOther:
			x.Reason = "not_switch"
		case baseline.WiredUnknown:
			x.Reason = "platform_unknown"
		case baseline.WiredSwitch:
		}
		return
	}
	x.Reason = w.Reason
	if w.Status == baseline.PortsUnknown {
		x.Complete = false
		for _, dim := range []evidence.Dimension{baseline.FacetNAC, baseline.FacetInterface} {
			x.Coverage[dim] = d.Coverage.Status(dim)
		}
	}
}

func (a *app) inspectDevice(cmd *cobra.Command, id assess.RuleID, name, file, port string) error {
	if file != "" && a.read.Live {
		return usageError(errReportLive)
	}
	sel, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return err
	}
	if cmd.Flags().Changed("device") && strings.TrimSpace(name) == "" {
		return usageError(flagDevice)
	}
	if cmd.Flags().Changed("report") && file == "" {
		return usageError(flagReport)
	}
	if cmd.Flags().Changed("interface") && (id != "nac.ports" || strings.TrimSpace(port) == "") {
		return usageError(errInterfaceContext)
	}
	if name == "" && sel.Empty() {
		return usageError(errNeedDevice)
	}
	var rep report.Report
	if file != "" {
		rep, err = a.explanationReport(cmd.Context(), file, sel, name)
	} else {
		rep, err = a.inspectFromSource(cmd, id, name, sel)
	}
	if err != nil {
		return err
	}
	i := slices.IndexFunc(rep.Checks, func(c report.Check) bool { return c.ID == id })
	if i < 0 {
		return usageError(errUnknownCheck, id)
	}
	dev, err := findDevice(rep.Devices, sel, name)
	if err != nil {
		return err
	}
	dev.Source = dev.Source.ForAssessment(a.env.Now())
	x := explainDevice(rep.Checks[i], *dev, rep.GeneratedAt)
	x.PolicyBasis, x.PolicyDigest, x.Environment = rep.PolicyBasis, rep.PolicyDigest, rep.Environment
	x.StandardDigest = rep.StandardDigest
	if file == "" && a.trialDigest.Valid() {
		x.StandardDigest, x.PolicyBasis, x.PolicyDigest = "", policyTrial, a.trialDigest
	}
	if port != "" {
		if err := x.selectPort(port); err != nil {
			return err
		}
	}
	return a.writeExplanation(cmd, x)
}

func (a *app) inspectFromSource(cmd *cobra.Command, id assess.RuleID, name string, sel device.Selector) (report.Report, error) {
	ctx := cmd.Context()
	app, err := a.build(ctx)
	if err != nil {
		return report.Report{}, err
	}
	if _, ok := app.Catalog.Lookup(id); !ok {
		return report.Report{}, usageError(errUnknownCheck, id)
	}
	selection, err := app.Runner.Select(ctx, sel)
	if err != nil {
		return report.Report{}, runError(err)
	}
	var target *device.Device
	for _, d := range selection.Devices() {
		if !matchesName(d, name) {
			continue
		}
		if target != nil {
			return report.Report{}, usageError(errDuplicateDevice, name)
		}
		target = &d
	}
	if target == nil {
		return report.Report{}, fmt.Errorf(errUnknownDevice, name)
	}
	one, err := selection.ForDevice(*target)
	if err != nil {
		return report.Report{}, runError(err)
	}
	rep, err := app.Runner.CheckSelection(ctx, one, []assess.RuleID{id}, batch.Events[report.Device]{})
	return rep, runError(err)
}

func matchesName(d device.Device, name string) bool {
	return name == "" || strings.EqualFold(d.Name, name) || d.ID == name || (d.Mgmt.IsValid() && d.Mgmt.String() == name)
}

func (a *app) writeExplanation(cmd *cobra.Command, x explanation) error {
	if err := a.writeObserved(cmd, x, []receipt{{Device: x.Device, Source: x.Source, Error: x.Error}}); err != nil {
		return err
	}
	if !a.json {
		out := bufio.NewWriter(cmd.OutOrStdout())
		renderDeclaration(out, x.Check)
		renderExplanation(out, x)
		if err := out.Flush(); err != nil {
			return runError(err)
		}
	}
	if !x.Complete {
		return errIncomplete
	}
	return nil
}

func findDevice(devices []report.Device, sel device.Selector, name string) (*report.Device, error) {
	var match *report.Device
	for i, d := range devices {
		if !sel.Match(d.Device) || !matchesName(d.Device, name) {
			continue
		}
		if match != nil {
			return nil, usageError(errDuplicateDevice, name)
		}
		match = &devices[i]
	}
	if match == nil {
		return nil, fmt.Errorf(errUnknownDevice, name)
	}
	return match, nil
}

func supportedReport(schema, operation string, resultVersion, version int) bool {
	return schema == term.OperationSchema && resultVersion == 1 && (operation == "baseline.check" || operation == "baseline.report") &&
		(version == 2 || version == 3 || version == 4 || version == 5 || version == report.SchemaVersion)
}

func renderDeclaration(out io.Writer, c report.Check) {
	fmt.Fprintf(out, textCheckMeta, term.SingleLine(string(c.ID)), term.SingleLine(c.Title), c.Severity, term.SingleLine(string(c.Category)), term.SingleLine(dimensions(c.Requires)))
	for _, name := range slices.Sorted(maps.Keys(c.Params)) {
		p := c.Params[name]
		fmt.Fprintf(out, textParam, term.SingleLine(name), term.SingleLine(string(p.Kind)))
		if value, err := json.Marshal(p.Default); p.Default != nil && err == nil {
			fmt.Fprintf(out, textControl, "内置默认值", term.SingleLine(string(value)))
		}
	}
}

func renderRequirement(out io.Writer, x explanation) {
	layer := cmp.Or(strings.Join(x.Layers, " > "), textBuiltinPolicy)
	fmt.Fprintf(out, textInspectedPolicy, term.SingleLine(x.Device.Label()), x.Enabled, x.Severity, term.SingleLine(layer))
	if x.PolicyBasis == policyTrial {
		fmt.Fprintf(out, textControl, "候选策略试算 SHA256", x.PolicyDigest)
	}
	if x.StandardDigest.Valid() {
		fmt.Fprintf(out, textControl, "正式策略摘要", x.StandardDigest)
	}
	if x.SeverityBy != "" {
		fmt.Fprintf(out, textControl, "严重度来源", term.SingleLine(x.SeverityBy))
	}
	for _, p := range x.Requirement.Parameters {
		from := term.SingleLine(x.ParamLayers[p.Name])
		fmt.Fprintf(out, textControl, "参数来源 "+p.Name, strings.TrimSpace(p.Source+" "+from))
	}
	if len(x.Params) > 0 {
		params, _ := json.Marshal(x.Params)
		fmt.Fprintf(out, textControl, textParams, term.SingleLine(string(params)))
	}
	if x.EnabledBy != "" {
		fmt.Fprintf(out, textControl, textEnableLayer, term.SingleLine(x.EnabledBy))
	}
}

func renderExplanation(out io.Writer, x explanation) {
	renderRequirement(out, x)
	reason := string(x.Outcome.Reason)
	if x.Reason != "" {
		reason = portReason(x.Reason)
	}
	if x.Error != "" {
		reason = x.Error
	}
	fmt.Fprintf(out, textExplainStatus, x.Status, term.SingleLine(reason))
	for _, dim := range slices.Sorted(maps.Keys(x.Coverage)) {
		fmt.Fprintf(out, textControl, term.SingleLine(string(dim)), term.SingleLine(string(x.Coverage[dim])))
	}
	at := ""
	if !x.Source.CapturedAt.IsZero() {
		at = x.Source.CapturedAt.Format(time.RFC3339)
	}
	fmt.Fprintf(out, textSourceRef, term.SingleLine(x.Source.File), term.SingleLine(string(x.Source.Status)), term.SingleLine(x.Source.Reason), at, term.SingleLine(string(x.Source.Digest)))
	fmt.Fprintf(out, textControl, textInspectedAt, x.InspectedAt.Format(time.RFC3339))
	for _, issue := range x.Issues {
		fmt.Fprintf(out, textControl, textIssue, term.SingleLine(issue.Code))
		for _, field := range issue.Fields {
			fmt.Fprintf(out, textControl, term.SingleLine(field.Key), term.SingleLine(field.Value))
		}
		if issue.Source != nil {
			renderRef(out, *issue.Source)
		}
	}
	if x.Actual != nil {
		fmt.Fprintf(out, textControl, textObserved, term.SingleLine(joinOr(*x.Actual, textNone)))
	}
	for _, v := range x.SNMPVersions {
		if v.VendorDefault {
			fmt.Fprintf(out, textControl, term.SingleLine(v.Version), textPlatformDefault)
		} else {
			fmt.Fprintf(out, textVersionLines, term.SingleLine(v.Version), v.Lines)
		}
	}
	if d := x.WiredDeployment; d != nil {
		renderWiredDeployment(out, *d)
	}
	if x.Interface != "" {
		fmt.Fprintf(out, textControl, textPort, term.SingleLine(x.Interface))
	}
	if x.Port != nil {
		renderPort(out, *x.Port)
	}
	if x.PortAccess != nil && len(x.PortAccess.Ports) > 0 {
		renderPortTotals(out, x.PortAccess.Ports)
		fmt.Fprint(out, textPortChoice)
	}
	if !x.Complete && x.Status == report.StatusFail {
		fmt.Fprint(out, textVerificationPartial)
	}
	renderExplanationResults(out, x)
	for _, w := range x.ExpiredWaivers {
		fmt.Fprintf(out, textControl, textExpired, term.SingleLine(w))
	}
}

func renderExplanationResults(out io.Writer, x explanation) {
	for _, r := range x.Results {
		f := r.Finding
		fmt.Fprintf(out, textControl, textSubject, term.SingleLine(subjectTail(f.Subject)))
		detail := f.Detail
		if x.PortAccess != nil {
			detail = findingDetail(f)
		}
		fmt.Fprintf(out, textActual, term.SingleLine(detail), term.SingleLine(f.Expected), term.SingleLine(f.Actual))
		if x.PortAccess == nil && x.Port == nil {
			renderFindingEvidence(out, f)
		}
		if r.Waiver != nil {
			w := r.Waiver
			fmt.Fprintf(out, textWaiver, term.SingleLine(w.ID), term.SingleLine(w.Reason), term.SingleLine(w.Owner), term.SingleLine(w.Expires))
		}
	}
}

func renderFindingEvidence(out io.Writer, f assess.Finding) {
	for i, field := range f.Fields {
		fmt.Fprintf(out, textControl, term.SingleLine(field.Key), term.SingleLine(field.Value))
		if field.Key == "interface" && i < len(f.Evidence) {
			renderRef(out, f.Evidence[i])
		}
	}
	if len(f.Fields) == 0 || f.Fields[0].Key != "interface" {
		for _, ref := range f.Evidence {
			renderRef(out, ref)
		}
	}
}

func renderRef(out io.Writer, ref evidence.SourceRef) {
	fmt.Fprintf(out, textEvidence, term.SingleLine(strings.TrimSpace(ref.Device+" "+ref.Command)), ref.Line, term.SingleLine(string(ref.Digest)))
}
