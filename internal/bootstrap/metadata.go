package bootstrap

import (
	"context"
	"maps"
	"slices"

	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
)

// TopicRow describes one selected rule family.
type TopicRow struct {
	Name        string `json:"topic"`
	Checks      int    `json:"checks"`
	Description string `json:"description"`
}

// CheckDescription is the shared CLI and linked rule metadata.
type CheckDescription struct {
	report.Check
	Topic string `json:"topic"`

	ParamTypes map[string]assess.ParamKind `json:"parameter_types,omitempty"`
}

// DescribeCheck projects a declaration without including sensitive defaults.
func DescribeCheck(m assess.Meta) CheckDescription {
	d := CheckDescription{Check: report.Declaration(m, check.SensitiveParam), Topic: report.Topic(m.ID), ParamTypes: map[string]assess.ParamKind{}}
	for _, p := range m.Params {
		d.ParamTypes[p.Name()] = p.Kind()
	}
	return d
}

var topicNames = map[string]string{
	"aaa": "管理登录、授权与计费", "account": "本地账户", "clock": "时区",
	"iface": "接口", "line": "VTY 与 Console", "logging": "Syslog",
	"nac": "802.1X 与 MAC 认证", "ntp": "时间同步", "service": "管理服务与 SSH ACL",
	"snmp": "SNMP 管理", "text.comware": "Comware 最佳实践", "text.nxos": "NX-OS 最佳实践",
}

// Checks lists only the selected declarations, without opening evidence.
func (c *Config) Checks(ctx context.Context, topics []string) ([]CheckDescription, error) {
	cat, err := c.CheckCatalog(ctx)
	if err != nil {
		return nil, err
	}
	ids, err := workflow.SelectChecks(cat.Metas(), topics, nil)
	if err != nil {
		return nil, err
	}
	rows := make([]CheckDescription, 0, len(ids))
	for _, id := range ids {
		rule, _ := cat.Lookup(id)
		rows = append(rows, DescribeCheck(rule.Meta()))
	}
	return rows, nil
}

// Topics summarizes a filtered catalog in stable topic order.
func Topics(checks []CheckDescription) []TopicRow {
	counts := map[string]int{}
	for _, d := range checks {
		counts[d.Topic]++
	}
	rows := make([]TopicRow, 0, len(counts))
	for _, name := range slices.Sorted(maps.Keys(counts)) {
		rows = append(rows, TopicRow{name, counts[name], topicNames[name]})
	}
	return rows
}
