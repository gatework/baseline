// Package operator exposes the baseline operator tasks to linked clients.
package operator

import (
	domain "github.com/gatework/baseline/internal/cli"
	op "github.com/gatework/netops/operator"
)

// Operations returns the executable tasks and human-operated routes.
func Operations() []op.Operation {
	return op.Catalog(domain.OperatorCommands(), domain.RunOperation, []op.Route{
		{Path: "survey", Effect: "read"},
		{Path: "cache.status", Effect: "read"},
		{Path: "check", Action: "collect", Effect: "collect", Flags: "topic check fail-on details max-age", Fixed: []string{"--collect"}},
		{Path: "check", Effect: "read", Flags: "topic check fail-on details snapshot"},
		{Path: "report", Effect: "read", Flags: "topic check fail-on details snapshot"},
		{Path: "explain", Effect: "read", Operands: "target"},
		{Path: "checks", Effect: "read", Flags: "topics topic"},
		{Path: "capabilities", Effect: "read"},
		{Path: "coverage", Effect: "read", Flags: "snapshot"},
		{Path: "collect", Effect: "collect", Flags: "max-age"},
		{Path: "change", Effect: "plan", Action: "plan", Flags: "check topic snapshot"},
		{Path: "settings.show", Effect: "read"},
		{Path: "settings.validate", Effect: "read"},
		{Path: "snapshot.list", Effect: "read"},
		{Path: "snapshot.show", Effect: "read", Operands: "target"},
		{Path: "change", Effect: "read", Action: "show"},
		{Path: "change", Effect: "operator_cli", Action: "apply"},
		{Path: "change", Effect: "verify", Action: "verify"},
	})
}
