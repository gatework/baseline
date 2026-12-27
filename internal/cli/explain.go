package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/assess"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/inventory"
)

type ruleExplanation struct {
	bootstrap.CheckDescription
	Effective *effectiveRule `json:"effective,omitempty"`
}

func (a *app) checksCmd() *cobra.Command {
	var topics []string
	var listTopics bool
	cmd := &cobra.Command{
		Use: "checks", Short: shortChecks, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := a.settings(cmd.Context())
			if err != nil {
				return err
			}
			checks, err := c.Checks(cmd.Context(), topics)
			if err != nil {
				return err
			}
			if listTopics {
				return a.renderTopics(cmd, bootstrap.Topics(checks))
			}
			if a.json {
				return writeResult(cmd, checks)
			}
			table := term.NewTable("检查项 ID", "默认严重级", "依赖维度", "检查内容")
			for _, d := range checks {
				table.Add(string(d.ID), d.Severity.String(), dimensions(d.Requires), d.Title)
			}
			_, err = table.Render(cmd.OutOrStdout(), 0)
			return runError(err)
		},
	}
	cmd.Flags().BoolVar(&listTopics, "topics", false, "列出可选专项及检查项数")
	cmd.Flags().StringSliceVar(&topics, "topic", nil, flagTopic)
	return cmd
}

func (a *app) renderTopics(cmd *cobra.Command, rows []bootstrap.TopicRow) error {
	if a.json {
		return writeResult(cmd, rows)
	}
	t := term.NewTable("专项", "检查项数", "检查范围")
	for _, row := range rows {
		t.Add(row.Name, strconv.Itoa(row.Checks), row.Description)
	}
	_, err := t.Render(cmd.OutOrStdout(), 0)
	return runError(err)
}

type effectiveRule struct {
	Device   device.Device   `json:"device"`
	Enabled  bool            `json:"enabled"`
	Severity assess.Severity `json:"severity"`
	Layers   []string        `json:"layers"`
	Params   map[string]any  `json:"params"`
}

func (a *app) explainCmd() *cobra.Command {
	var name, file, port string
	cmd := &cobra.Command{
		Use: "explain CHECK", Short: shortExplain, Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("device") || cmd.Flags().Changed("report") || cmd.Flags().Changed("interface") {
				return a.inspectDevice(cmd, assess.RuleID(args[0]), name, file, port)
			}
			catalog, err := loadCatalog(cmd.Context(), a)
			if err != nil {
				return err
			}
			id := assess.RuleID(args[0])
			r, ok := catalog.Lookup(id)
			if !ok {
				return usageError(errUnknownCheck, id)
			}
			m := r.Meta()
			var e *effectiveRule
			if cmd.Flags().Changed("select") || cmd.Flags().Changed("exclude") {
				filter, err := ncli.DeviceSelector(cmd)
				if err != nil {
					return err
				}
				e, err = a.effective(cmd.Context(), filter, m)
				if err != nil {
					return err
				}
			}
			if a.json {
				return writeResult(cmd, ruleExplanation{bootstrap.DescribeCheck(m), e})
			}
			w := bufio.NewWriter(cmd.OutOrStdout())
			fmt.Fprintf(w, textCheckMeta, m.ID, sanitize(m.Title), m.Severity, m.Category, dimensions(m.Requires))
			for _, p := range m.Params {
				fmt.Fprintf(w, textParam, p.Name(), p.Kind())
			}
			if e != nil {
				params, err := json.Marshal(e.Params)
				if err != nil {
					return err
				}
				fmt.Fprintf(w, textResolved, sanitize(e.Device.Label()), e.Enabled, e.Severity, sanitize(strings.Join(e.Layers, " > ")), params)
			}
			return runError(w.Flush())
		},
	}
	cmd.Flags().StringVar(&name, "device", "", flagDevice)
	cmd.Flags().StringVar(&file, "report", "", flagReport)
	cmd.Flags().StringVar(&port, "interface", "", flagInterface)
	return cmd
}

func (a *app) effective(ctx context.Context, filter device.Selector, m assess.Meta) (*effectiveRule, error) {
	app, err := a.build(ctx)
	if err != nil {
		return nil, err
	}
	all, err := app.Runner.Devices(ctx, noSelector())
	if err != nil {
		return nil, err
	}
	targets, err := inventory.Targets(filter, all)
	if err != nil {
		return nil, err
	}
	if len(targets) != 1 {
		return nil, usageError("选择范围包含多台设备（%d 台），请用 --select 指定单一管理 IP", len(targets))
	}
	d := targets[0]
	res, err := app.Policy.Resolve(d, a.env.Now(), app.Catalog.IDs())
	if err != nil {
		return nil, err
	}
	r := res.Policy.Rules[m.ID]
	params := r.Params
	if _, ok := params["forbidden"]; m.ID == "snmp.default_community" && ok {
		params = maps.Clone(params)
		params["forbidden"] = "[REDACTED]"
	}
	sev := m.Severity
	if r.Severity.Valid() {
		sev = r.Severity
	}
	return &effectiveRule{Device: d, Enabled: r.Enabled == nil || *r.Enabled, Severity: sev, Layers: res.Layers, Params: params}, nil
}

func dimensions(dims []evidence.Dimension) string {
	parts := make([]string, len(dims))
	for i, d := range dims {
		parts[i] = string(d)
	}
	return strings.Join(parts, ",")
}
