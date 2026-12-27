package cli

import (
	"context"
	"errors"
	"io/fs"

	"github.com/spf13/cobra"

	"github.com/gatework/baseline/internal/bootstrap"
	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/cli/cachecmd"
	"github.com/gatework/netops/v2/cli/settings"
	"github.com/gatework/netops/v2/store"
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

func (a *app) bindSettings(c bootstrap.Config) bootstrap.Config {
	layout := a.runtimeEnv()
	if c.Environment != "" && c.Environment != a.env.OperatorEnvironment {
		c = bootstrap.Config{}
	}
	// Device access and storage are bound by the service. Only compatible
	// policy, vendor aliases, naming rules and worker defaults carry over.
	c.Environment = a.env.OperatorEnvironment
	c.Inventory, c.SSH.Port, c.SSH.KnownHosts = "", 0, ""
	if layout.Managed() {
		c.BindCollections(layout.Paths(c.Environment))
		return c
	}
	c.BackupDir = layout.ToolDir("")
	c.Source = store.LatestDir(layout.ToolDir(c.Environment))
	return c
}

func (a *app) settingsCommand() *cobra.Command {
	layout := a.runtimeEnv()
	bound := func(ctx context.Context, doc nboot.SettingsFile) error {
		c, err := bootstrap.ParseSettings(doc, layout)
		if err != nil {
			return err
		}
		if err = c.Compile(ctx); err != nil {
			return err
		}
		if a.env.OperatorEnvironment == "" && a.read.Environment == "" {
			return nil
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
		return nil
	}
	group := settings.DocumentCommand(layout, bound)
	if a.env.OperatorEnvironment == "" {
		return group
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
