package report

import (
	"strings"

	"github.com/gatework/netops/v2/assess"
)

// Topic returns the check family used for selection and report grouping.
// Semantic checks use families such as "snmp". Vendor and custom text
// checks use the rule pack's family, such as "text.comware".
func Topic(id assess.RuleID) string {
	name := string(id)
	if before, _, ok := strings.CutLast(name, "."); ok {
		return before
	}
	return name
}
