package operator

import native "github.com/gatework/netops/v2/operator"

// managedAccess records the reviewed side effects and supported resource bounds.
func managedAccess(ops []native.Operation) []native.Operation {
	return native.DeclareAccess(ops, []native.AccessGroup{
		{Effect: "collect", Permission: "collect", Scope: "observation", Names: "refresh"},
		{Effect: "collect", Permission: "collect", Scope: "environment", Names: "cache.import check.collect check.live collect coverage.live explain.live recheck.collect recheck.live report.collect report.live survey.live"},
		{Effect: "operator_cli", Permission: "operator_cli", Scope: "environment", Names: "change.apply settings.import"},
		{Effect: "plan", Permission: "plan", Scope: "environment", Names: "change.plan"},
		{Effect: "plan", Permission: "plan+save+sensitive_read", Scope: "environment", Names: "standard.save"},
		{Effect: "plan", Permission: "plan+save", Scope: "environment", Names: "change.export check.trial.export check.export report.export survey.draft"},
		{Effect: "read", Permission: "read", Scope: "environment", Names: "collect.preview current collections members cache.status capabilities checks coverage snapshot.list"},
		{Effect: "read", Permission: "sensitive_read", Scope: "environment", Names: "status waivers standard.show standard.suggest standard.preview patrol review policy.impact model cache.import.preview change.show change.show_file check.trial check explain recheck report settings.import.preview settings.show settings.validate snapshot.show survey"},
		{Effect: "verify", Permission: "verify", Scope: "receipt", Names: "change.verify"},
	})
}
