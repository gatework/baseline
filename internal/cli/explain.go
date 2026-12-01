package cli

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/term"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/report"
)

func (a *app) checksCmd() *cobra.Command {
	return &cobra.Command{Use: "checks", Short: shortChecks, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		checks, err := a.declarations(cmd.Context())
		if err != nil {
			return err
		}
		if a.json {
			return writeResult(cmd, checks)
		}
		table := term.NewTable(textID, textSeverity, textDimensions, textTitle)
		for _, c := range checks {
			table.Add(string(c.ID), c.Severity.String(), dims(c), term.SingleLine(c.Title))
		}
		_, err = table.Render(cmd.OutOrStdout(), 0)
		return runError(err)
	}}
}

type explanation struct {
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
	Results         []report.Result                        `json:"results"`
}

func explainDevice(c report.Check, d report.Device, at time.Time) explanation {
	x := explanation{Check: c, InspectedAt: at, Device: d.Device, Layers: d.Layers, Source: d.Source, Error: d.Error, ExpiredWaivers: d.ExpiredWaivers,
		Status: d.Status(c.ID), Coverage: map[evidence.Dimension]evidence.Status{}, Results: []report.Result{}}
	x.Enabled, x.Severity, x.Params = c.Effective(d)
	x.EnabledBy = d.EnabledBy[c.ID]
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
	switch x.Check.ID {
	case "nac.ports":
		x.WiredDeployment = d.WiredDeployment
		if x.Outcome.State != assess.RuleRan || d.PortAccess == nil || d.Error != "" {
			return
		}
		x.PortAccess, x.Reason, x.Complete = d.PortAccess, d.PortAccess.Reason, !d.PortAccess.Incomplete()
		if !x.Complete && x.Reason == "" {
			x.Reason = "partial_config"
		}
		for _, dim := range []evidence.Dimension{baseline.FacetNAC, baseline.FacetInterface} {
			x.Coverage[dim] = d.Coverage.Status(dim)
		}
	case "nac.dot1x":
		x.WiredDeployment = d.WiredDeployment
		if x.Outcome.State == assess.RuleRan {
			if d.WiredDeployment != nil {
				x.Reason = d.WiredDeployment.Reason
				if d.WiredDeployment.Status == baseline.PortsUnknown {
					for _, dim := range []evidence.Dimension{baseline.FacetNAC, baseline.FacetInterface} {
						x.Coverage[dim] = d.Coverage.Status(dim)
					}
				}
				return
			}
			switch d.Wired {
			case baseline.WiredOther:
				x.Reason = "not_switch"
			case baseline.WiredUnknown:
				x.Reason = "platform_unknown"
			case baseline.WiredSwitch:
			}
		}
	case "line.vty_ssh_only":
		if d.Coverage.Status(baseline.FacetLine) == evidence.StatusPartial && x.Outcome.State != assess.RuleDisabled {
			x.Coverage[baseline.FacetLine] = evidence.StatusPartial
			x.Complete = false
		}
	}
}

func (a *app) explainCmd() *cobra.Command {
	var name, file, port string
	cmd := &cobra.Command{Use: "explain CHECK", Short: shortExplain, Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if file != "" && a.read.Live {
				return errors.New(errReportLive)
			}
			id := assess.RuleID(args[0])
			if cmd.Flags().Changed("interface") && (id != "nac.ports" || strings.TrimSpace(port) == "" || name == "") {
				return errors.New(errInterfaceContext)
			}
			rep, err := a.explainReport(cmd.Context(), name, file)
			if err != nil {
				return err
			}
			i := slices.IndexFunc(rep.Checks, func(c report.Check) bool { return c.ID == id })
			if i < 0 {
				return fmt.Errorf(errUnknownCheck, id)
			}
			c := rep.Checks[i]
			if name == "" {
				if a.json {
					return writeResult(cmd, c)
				}
				out := bufio.NewWriter(cmd.OutOrStdout())
				renderDeclaration(out, c)
				return runError(out.Flush())
			}
			sel, err := a.selector()
			if err != nil {
				return err
			}
			match, err := findDevice(rep.Devices, sel, name)
			if err != nil {
				return err
			}
			x := explainDevice(c, *match, rep.GeneratedAt)
			if port != "" {
				if err := x.selectPort(port); err != nil {
					return err
				}
			}
			return a.writeExplanation(cmd, x)
		},
	}
	cmd.Flags().StringVar(&name, "device", "", flagDevice)
	cmd.Flags().StringVar(&file, "report", "", flagReport)
	cmd.Flags().StringVar(&port, "interface", "", flagInterface)
	return cmd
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

func (a *app) explainReport(ctx context.Context, name, path string) (report.Report, error) {
	if path != "" {
		if name == "" {
			return report.Report{}, errors.New(errNeedDevice)
		}
		return readReport(path)
	}
	if name == "" {
		checks, err := a.declarations(ctx)
		return report.Report{Checks: checks}, err
	}
	sel, err := a.selector()
	if err != nil {
		return report.Report{}, err
	}
	app, err := a.build(ctx)
	if err != nil {
		return report.Report{}, err
	}
	rep, err := app.Runner.CheckDevice(ctx, sel, name)
	return rep, runError(err)
}

func findDevice(devices []report.Device, sel device.Selector, name string) (*report.Device, error) {
	var match *report.Device
	for i, d := range devices {
		if !sel.Match(d.Device) || !workflow.MatchesDevice(d.Device, name) {
			continue
		}
		if match != nil {
			return nil, fmt.Errorf(errDuplicateDevice, name)
		}
		match = &devices[i]
	}
	if match == nil {
		return nil, fmt.Errorf(errUnknownDevice, name)
	}
	return match, nil
}

func readReport(path string) (report.Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return report.Report{}, runError(err)
	}
	defer f.Close()
	var doc struct {
		Schema string        `json:"schema"`
		Result report.Report `json:"result"`
	}
	dec := json.NewDecoder(f)
	if err := dec.Decode(&doc); err != nil {
		return report.Report{}, fmt.Errorf("%s: %w", errReport, err)
	}
	if doc.Schema != "baseline.check.v1" || (doc.Result.SchemaVersion != 2 && doc.Result.SchemaVersion != report.SchemaVersion) || len(doc.Result.Checks) == 0 ||
		dec.Decode(new(json.RawMessage)) != io.EOF {
		return report.Report{}, errors.New(errReport)
	}
	return doc.Result, nil
}

func dims(c report.Check) string {
	parts := make([]string, len(c.Requires))
	for i, d := range c.Requires {
		parts[i] = string(d)
	}
	return strings.Join(parts, ",")
}

func renderDeclaration(out io.Writer, c report.Check) {
	fmt.Fprintf(out, textCheckMeta, term.SingleLine(string(c.ID)), term.SingleLine(c.Title), c.Severity, term.SingleLine(string(c.Category)), term.SingleLine(dims(c)))
	for _, name := range slices.Sorted(maps.Keys(c.Params)) {
		fmt.Fprintf(out, textParam, term.SingleLine(name), term.SingleLine(string(c.Params[name].Kind)))
	}
}

func renderExplanation(out io.Writer, x explanation) {
	layer := cmp.Or(strings.Join(x.Layers, " > "), textBuiltinPolicy)
	fmt.Fprintf(out, textResolved, term.SingleLine(x.Device.Label()), x.Enabled, x.Severity, term.SingleLine(layer))
	if len(x.Params) > 0 {
		params, _ := json.Marshal(x.Params)
		fmt.Fprintf(out, textControl, textParams, term.SingleLine(string(params)))
	}
	if x.EnabledBy != "" {
		fmt.Fprintf(out, textControl, textEnableLayer, term.SingleLine(x.EnabledBy))
	}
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
	if d := x.WiredDeployment; d != nil && len(d.Interfaces) > 0 {
		fmt.Fprintf(out, textWiredDeployment, len(d.Interfaces), term.SingleLine(d.Interfaces[0].Name), d.Interfaces[0].Line, d.GlobalEnabled)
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
