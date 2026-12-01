package report

import (
	"strings"

	"github.com/gatework/netops/assess"
)

// Topic returns the check family used for selection and report grouping.
// Semantic checks use families such as "snmp". Vendor and custom text
// checks use the rule pack's family, such as "text.comware".
func Topic(id assess.RuleID) string {
	name := string(id)
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		return name[:i]
	}
	return name
}
