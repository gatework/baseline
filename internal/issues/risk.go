package issues

import (
	"cmp"
	"strings"
	"time"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
)

// Risk is the identity and priority of one object deviation. The caller
// selects rule names for its audience. Raw object names stay outside this type.
type Risk struct {
	Device   string          `json:"device_key"`
	Rule     string          `json:"rule"`
	Object   string          `json:"object_key"`
	Finding  string          `json:"finding_id"`
	Severity string          `json:"severity"`
	Open     bool            `json:"open"`
	Code     string          `json:"reason_code"`
	Line     int             `json:"line,omitempty"`
	Evidence string          `json:"evidence_ref"`
	Rank     assess.Severity `json:"-"`
}

// Diagnosis describes one finding without unreviewed text or configuration values.
type Diagnosis struct {
	Requirement      report.Requirement `json:"requirement"`
	Standard         evidence.Digest    `json:"standard_sha256,omitempty"`
	Fact             *Fact              `json:"fact,omitempty"`
	Risk             Risk               `json:"finding"`
	Policy           string             `json:"policy_sha256,omitempty"`
	Observed         time.Time          `json:"observed_at,omitzero"`
	EvidenceComplete bool               `json:"evidence_complete"`
	Lines            []int              `json:"lines"`
	AdditionalLines  int                `json:"additional_lines,omitempty"`
	ObjectKind       string             `json:"object_kind"`
}

// ObjectID binds an object to a device and environment.
func ObjectID(env, key, object string) string {
	return report.ObjectID(env, key, object)
}

// FindingID is stable across new observations and line number changes.
func FindingID(object string, rule assess.RuleID, part report.Deviation) string {
	return report.FindingID(object, rule, part)
}

// EvidenceID returns the stable reference of the recorded configuration.
func EvidenceID(src report.Source, key string) string {
	if src.BatchID != "" {
		return evidence.ObservationID(src.BatchID, key, 0)
	}
	if !src.Digest.Valid() {
		return ""
	}
	return string(evidence.NewHasher("baseline/configuration/v1").String("snapshot", string(src.Snapshot)).String("device", key).String("sha256", string(src.Digest)).Sum())
}

// ReasonCode maps reviewed deviations to display-independent codes.
func ReasonCode(id assess.RuleID, p report.Deviation) string {
	if id == "aaa.server_rank" && strings.HasPrefix(p.Deviation, "function=") {
		return "primary_missing"
	}
	switch p.Deviation {
	case "kind=missing":
		return "required_statement_missing"
	case "kind=unexpected":
		return "forbidden_statement_present"
	case "problem=order":
		return "endpoint_order"
	case "problem=too_few":
		return "insufficient_endpoints"
	case "deviation=local_fallback":
		return "local_fallback_missing"
	case "deviation=method_none.login":
		return "login_method_none"
	case "deviation=method_none.command":
		return "command_method_none"
	case "deviation=method_none.authorization":
		return "authorization_method_none"
	case "function=command":
		return "command_authorization"
	case "function=command accounting":
		return "command_accounting"
	case "problem=missing":
		return "missing_endpoint"
	case "problem=unexpected":
		return "unexpected_endpoint"
	case "function=login":
		return "login_method"
	case "function=authorization":
		return "authorization_method"
	case "function=accounting":
		return "accounting_method"
	}
	if strings.HasPrefix(p.Deviation, "deviation=server_key.") {
		return "server_key_missing"
	}
	if p.Binding != "" {
		return "binding_mismatch"
	}
	if p.Port != "" {
		return "interface_mismatch"
	}
	return "policy_mismatch"
}

// CompareRisk orders more severe and open findings first, then by identity.
func CompareRisk(a, b Risk) int {
	if a.Rank != b.Rank {
		return cmp.Compare(b.Rank, a.Rank)
	}
	if a.Open != b.Open {
		if a.Open {
			return -1
		}
		return 1
	}
	return cmp.Or(cmp.Compare(a.Device, b.Device), cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.Object, b.Object), cmp.Compare(a.Finding, b.Finding))
}
