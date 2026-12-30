package cli

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/inventory"
)

type onlineOptions struct {
	maxAge               time.Duration
	all, preview         bool
	dimensions           []string
	inventory, backupDir string
}

func (o *onlineOptions) flags(cmd *cobra.Command) {
	if cmd.Name() != "recheck" {
		cmd.Flags().BoolVar(&o.all, "all", false, "明确采集清单内全部设备，可配合 --exclude")
	}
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
	if cmd.Name() != "recheck" && (o.all && cmd.Flags().Changed("select") || !o.preview && !o.all && !cmd.Flags().Changed("select")) {
		return nil, bootstrap.Collection{}, usageError("采集需要明确指定 --select 或 --all，二者互斥")
	}
	for _, dim := range o.dimensions {
		if dim != "configuration" {
			return nil, bootstrap.Collection{}, usageError("--dimension 仅支持 configuration")
		}
	}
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
	profile, err := a.profile(cmd.Context(), c, c.Inventory == "")
	if err != nil {
		return nil, bootstrap.Collection{}, err
	}
	if cmd.Name() == "collect" && !cmd.Flags().Changed("max-age") && operator.DeviceAuthorization(cmd.Context()) == nil {
		c.MaxAge = profile.AutomaticAge(false, true)
	}
	if profile != nil {
		if o.inventory != "" {
			profile.Inventory = o.inventory
		}
		if o.backupDir == "" {
			c.BackupDir = bootstrap.EnvironmentCollectionDir(a.runtimeEnv(), c.BackupDir, profile.Name)
		}
	}
	ctx := cmd.Context()
	var concurrency *nboot.ResolvedCollection
	if profile != nil && profile.Paths.Dir != "" {
		profile = profile.WithModuleParallel("baseline", c.ModuleParallel)
		policy, err := profile.ResolveCollection("baseline", a.workers)
		if err != nil {
			return nil, bootstrap.Collection{}, err
		}
		policy.Limit(operator.LimitParallel(ctx, policy.Parallel, policy.ModuleParallel), "caller")
		c.Workers = policy.Parallel
		concurrency = &policy
	}
	if !o.preview && a.env.foregroundCollection && a.runtimeEnv().Managed() {
		ctx, err = bootstrap.LocalCollection(ctx, c.Workers)
		if err != nil {
			return nil, bootstrap.Collection{}, err
		}
	}
	events := progress.collectionEvents()
	events.Preview = o.preview
	events.Concurrency = concurrency
	app, result, err := bootstrap.Collect(ctx, c, a.runtimeEnv(), profile, a.envFile, a.noSettings, sel, a.env.Now(), events)
	if result.ID != "" || o.preview {
		result.Environment = a.runtimeEnv().EnvironmentName(profile)
	}
	return app, result, err
}

func (a *app) collectCmd() *cobra.Command {
	var o onlineOptions
	cmd := &cobra.Command{Use: "collect", Short: "采集当前运行配置并保存为离线备份", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		kind, err := ncli.CollectionKind(cmd)
		if err != nil {
			return err
		}
		if kind != "" && kind != "running-config" {
			return usageError("baseline 仅支持 --kind running-config")
		}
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
		return a.finishCollection(cmd, o.preview, result, err)
	}}
	if a.env.foregroundCollection && !a.runtimeEnv().Managed() {
		cmd.PreRunE = func(cmd *cobra.Command, _ []string) error {
			c, err := a.settings(cmd.Context())
			if err != nil {
				return err
			}
			ctx, err := bootstrap.LocalCollection(cmd.Context(), c.Workers)
			if err != nil {
				return err
			}
			cmd.SetContext(ctx)
			return nil
		}
	}
	o.flags(cmd)
	cmd.Flags().BoolVar(&o.preview, "dry-run", false, "只解析目标与采集范围，不连接设备也不写入批次")
	ncli.SetPreviewSchema(cmd, "baseline.collect.preview.v1")
	ncli.KindFlag(cmd)
	cmd.Flags().StringArrayVar(&o.dimensions, "dimension", nil, "采集维度 configuration")
	ncli.SetChoices(cmd.Flags().Lookup("dimension"), "configuration")
	ncli.SetChoices(cmd.Flags().Lookup("kind"), "running-config")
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
	if opts.all {
		return nil, nil, usageError("--all 仅用于采集")
	}
	if cmd.Flags().Changed("inventory") || cmd.Flags().Changed("collection-dir") {
		return nil, nil, usageError("--inventory 和 --collection-dir 用于 --collect 模式")
	}
	if cmd.Name() == "recheck" {
		app, err := a.buildReview(cmd.Context())
		return app, nil, err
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

func (a *app) finishCollection(cmd *cobra.Command, preview bool, result bootstrap.Collection, err error) error {
	printCollectionFailures(cmd, result)
	if publication := exporting(cmd.Context()); publication != nil && result.ID != "" {
		if err == nil {
			err = a.stageExport(cmd.Context(), result.Environment, "baseline-export", result.ID, []string{result.ID}, publication)
		}
		if err != nil {
			publication.Blocked = true
			result.Export = "hold_failed"
		}
	}
	if err != nil && result.ID == "" && !(a.json && errors.Is(err, inventory.ErrNoTargets)) {
		return err
	}
	switch {
	case a.json:
		if e := writeResult(cmd, result); e != nil {
			return e
		}
	case err != nil:
		fmt.Fprintln(cmd.ErrOrStderr(), "已保存批次", result.ID)
	case preview:
		for _, d := range result.Targets {
			if _, e := fmt.Fprintln(cmd.OutOrStdout(), sanitize(d.ID), d.Mgmt, "configuration"); e != nil {
				return runError(e)
			}
		}
	default:
		if _, e := fmt.Fprintln(cmd.OutOrStdout(), sanitize(cmp.Or(result.Latest, result.Path))); e != nil {
			return runError(e)
		}
	}
	if err != nil || len(result.Failed) > 0 {
		return errIncomplete
	}
	return nil
}
