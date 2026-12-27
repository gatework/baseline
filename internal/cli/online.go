package cli

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/gatework/netops/v2/device"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/inventory"
)

type onlineOptions struct {
	maxAge               time.Duration
	inventory, backupDir string
}

func (o *onlineOptions) flags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&o.inventory, "inventory", "", "采集目标清单 YAML 文件")
	cmd.Flags().StringVar(&o.backupDir, "collection-dir", "", "旧版备份目录选项，采集批次由当前环境管理")
}

func (a *app) progressOutput(cmd *cobra.Command) io.Writer {
	if a.quiet {
		return io.Discard
	}
	return cmd.ErrOrStderr()
}

func (a *app) collect(cmd *cobra.Command, o onlineOptions, sel device.Selector, progress *onlineProgress) (*bootstrap.App, bootstrap.Collection, error) {
	if a.runtimeEnv().Managed() && cmd.Flags().Changed("collection-dir") {
		return nil, bootstrap.Collection{}, usageError("--collection-dir 已停用，请用 netops settings paths --module baseline 查看采集目录")
	}
	c, err := a.inspectionSettings(cmd.Context())
	if err != nil {
		return nil, bootstrap.Collection{}, err
	}
	c.Snapshot = ""
	c.MaxAge = o.maxAge
	if o.inventory != "" {
		c.Inventory = o.inventory
	}
	if o.backupDir != "" {
		c.BackupDir = o.backupDir
	}
	if cmd.Flags().Changed("parallel") {
		c.Workers = a.workers
	}
	profile, err := a.profile(cmd.Context(), c, c.Inventory == "")
	if err != nil {
		return nil, bootstrap.Collection{}, err
	}
	if profile != nil {
		if o.inventory != "" {
			profile.Inventory = o.inventory
		}
		if o.backupDir == "" {
			c.BackupDir = bootstrap.EnvironmentCollectionDir(a.runtimeEnv(), c.BackupDir, profile.Name)
		}
	}
	app, result, err := bootstrap.Collect(cmd.Context(), c, a.runtimeEnv(), profile, a.envFile, a.noSettings, sel, a.env.Now(), progress.collectionEvents())
	if result.ID != "" {
		result.Environment = a.runtimeEnv().EnvironmentName(profile)
	}
	return app, result, err
}

func (a *app) collectCmd() *cobra.Command {
	var o onlineOptions
	cmd := &cobra.Command{Use: "collect", Short: "采集当前运行配置并保存为离线备份", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if err := ncli.ValidateCollection(true, o.maxAge); err != nil {
			return err
		}
		if cmd.Flags().Changed("snapshot") {
			return usageError("collect 需要在线采集，不能同时指定 --snapshot")
		}
		sel, err := ncli.DeviceSelector(cmd)
		if err != nil {
			return err
		}
		progress := newOnlineProgress(cmd.Context(), a.progressOutput(cmd), a.env.Environ["TERM"] == "dumb")
		_, result, err := a.collect(cmd, o, sel, progress)
		progress.Close()
		printCollectionFailures(cmd, result)
		if a.json && errors.Is(err, inventory.ErrNoTargets) {
			if err := writeResult(cmd, result); err != nil {
				return err
			}
			return errIncomplete
		}
		if err != nil {
			return err
		}
		if a.json {
			if err := writeResult(cmd, result); err != nil {
				return err
			}
		} else {
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), sanitize(cmp.Or(result.Latest, result.Path))); err != nil {
				return runError(err)
			}
		}
		if len(result.Failed) > 0 {
			return errIncomplete
		}
		return nil
	}}
	o.flags(cmd)
	ncli.CollectionFlags(cmd.Flags(), nil, &o.maxAge)
	return cmd
}

func (a *app) checkSource(cmd *cobra.Command, opts onlineOptions, sel device.Selector, progress *onlineProgress) (*bootstrap.App, *bootstrap.Collection, error) {
	if progress != nil {
		if cmd.Flags().Changed("snapshot") {
			return nil, nil, usageError("--collect 不能与 --snapshot 同用")
		}
		app, result, err := a.collect(cmd, opts, sel, progress)
		return app, &result, err
	}
	if cmd.Flags().Changed("inventory") || cmd.Flags().Changed("collection-dir") {
		return nil, nil, usageError("--inventory 和 --collection-dir 用于 --collect 模式")
	}
	app, err := a.build(cmd.Context())
	return app, nil, err
}

func printCollectionFailures(cmd *cobra.Command, result bootstrap.Collection) {
	if cmd.Context().Err() != nil {
		return
	}
	for _, failure := range result.Failed {
		fmt.Fprintf(cmd.ErrOrStderr(), "采集失败：%s\n", failure)
	}
}
