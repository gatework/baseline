package operator

import (
	local "github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/netops/v2/bootstrap"
)

// LayoutSpec declares the module's storage and offline configuration check.
func LayoutSpec() bootstrap.ModuleSpec {
	return bootstrap.ModuleSpec{
		Name:     "baseline",
		Purposes: []bootstrap.Purpose{bootstrap.Collections, bootstrap.Changes, bootstrap.Recordings},
		Validate: func(env bootstrap.Env, doc bootstrap.SettingsFile) error {
			_, err := local.ParseSettings(doc, env)
			return err
		},
	}
}
