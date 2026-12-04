package cli

import (
	"context"
	"errors"
	"io/fs"

	"github.com/spf13/cobra"

	"github.com/gatework/baseline/internal/bootstrap"
	nboot "github.com/gatework/netops/bootstrap"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/cli/cachecmd"
	"github.com/gatework/netops/cli/settings"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store"
)

func (a *app) operatorProfile(ctx context.Context) (*nboot.Environment, error) {
	name := a.env.OperatorEnvironment
	if a.read.Environment != "" && name != a.read.Environment {
		return nil, usageError("请求与服务绑定的环境不同")
	}
	profile, err := a.runtimeEnv().ReadEnvironment(ctx, name, "")
	if name == "default" && errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	return profile, err
}

func (a *app) bindSettings(ctx context.Context, c bootstrap.Config) (bootstrap.Config, error) {
	layout := a.runtimeEnv()
	if c.Environment != "" && c.Environment != a.env.OperatorEnvironment {
		c = bootstrap.Config{}
	}
	// Device access and storage are bound by the service. Only compatible
	// policy, vendor aliases, naming rules and worker defaults carry over.
	c.Environment = a.env.OperatorEnvironment
	c.Inventory, c.SSH.Port, c.SSH.KnownHosts = "", 0, ""
	c.BackupDir = layout.ToolDir("")
	c.Source = store.LatestDir(layout.ToolDir(c.Environment))
	if a.policy != "" {
		body, _, err := nboot.ReadFile(ctx, a.policy, false)
		if err != nil {
			return c, err
		}
		c.Policy = bootstrap.Policy{Inline: body}
		a.trialDigest = evidence.DigestOf(body)
	}
	return c, nil
}

func (a *app) settingsCommand() *cobra.Command {
	layout := a.runtimeEnv()
	schema := settings.WithSnapshotIDs(settings.Schema[bootstrap.Config], "snapshot")
	validate := func(_ context.Context, doc nboot.SettingsFile) error {
		if err := schema(doc.Body); err != nil {
			return err
		}
		return bootstrap.ValidateSettings(doc, layout)
	}
	bound := func(ctx context.Context, doc nboot.SettingsFile) error {
		if err := schema(doc.Body); err != nil {
			return err
		}
		var c bootstrap.Config
		if err := nboot.DecodeYAML(doc.Body, &c); err != nil {
			return err
		}
		environment := a.env.OperatorEnvironment
		if environment == "" {
			environment = a.read.Environment
		}
		if c.Environment != "" && c.Environment != environment {
			return usageError("设置文件属于其他环境")
		}
		if c.Snapshot != "" {
			set, err := cachecmd.Pinned(ctx, layout, environment, "", c.Snapshot)
			if err != nil {
				return err
			}
			if set.Manifest.Kind != "configuration" {
				return usageError("默认基线快照需要 configuration 证据")
			}
		}
		return bootstrap.ValidateSettings(doc, layout)
	}
	group := settings.DocumentCommand(layout, bound)
	if a.env.OperatorEnvironment == "" {
		native := settings.DocumentCommand(layout, validate)
		imp, _, _ := native.Find([]string{"import"})
		scoped, _, _ := group.Find([]string{"import"})
		run := imp.RunE
		imp.RunE = func(cmd *cobra.Command, args []string) error {
			if a.read.Environment != "" {
				return scoped.RunE(cmd, args)
			}
			return run(cmd, args)
		}
		return native
	}
	for _, name := range []string{"show", "validate"} {
		child, _, _ := group.Find([]string{name})
		run := child.RunE
		child.RunE = func(cmd *cobra.Command, args []string) error {
			if len(args) != 0 {
				return run(cmd, args)
			}
			return a.describeSettings(cmd, name == "show", bound)
		}
	}
	return group
}

func (a *app) describeSettings(cmd *cobra.Command, show bool, bound func(context.Context, nboot.SettingsFile) error) error {
	layout := a.runtimeEnv()
	profile, err := a.operatorProfile(cmd.Context())
	if err != nil {
		return err
	}
	doc, err := layout.ReadSettings(cmd.Context(), "", false)
	if err != nil {
		return err
	}
	if doc.Path != "" {
		var c bootstrap.Config
		if err := nboot.DecodeYAML(doc.Body, &c); err != nil {
			return err
		}
		if c.Environment != "" && c.Environment != a.env.OperatorEnvironment {
			doc = nboot.SettingsFile{}
		}
	}
	if show {
		return ncli.WriteCommandResult(cmd, settings.DescribeResolved(layout, doc, profile, ""), nil)
	}
	if doc.Path != "" {
		if err := bound(cmd.Context(), doc); err != nil {
			return err
		}
	}
	return ncli.WriteCommandResult(cmd, map[string]any{"valid": true, "path": doc.Path}, nil)
}
