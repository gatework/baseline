package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/backup"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/workflow"
)

func (a *app) collectionStatus() *cobra.Command {
	group := &cobra.Command{Use: "collection", Short: "查看采集证据"}
	group.AddCommand(&cobra.Command{Use: "status", Short: "查看配置备份的观测时间、覆盖范围和失败原因", Args: cobra.NoArgs, RunE: a.status})
	return group
}

func (a *app) status(cmd *cobra.Command, _ []string) error {
	if a.read.Live {
		return fmt.Errorf("%w：collection status 读取归档，请使用 collect 采集设备", ncli.ErrUsage)
	}
	c, err := a.load(cmd.Context())
	if err != nil {
		return err
	}
	sel, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return err
	}
	status, err := a.statusEvidence(cmd.Context(), c, sel)
	if err != nil {
		return err
	}
	if a.json {
		err = writeResult(cmd, status)
	} else {
		err = runError(writeStatus(cmd.OutOrStdout(), status))
	}
	if err != nil {
		return err
	}
	if status.Counts.Selected == 0 || status.Counts.Available != status.Counts.Selected {
		return errIncomplete
	}
	return nil
}
func (a *app) statusEvidence(ctx context.Context, c bootstrap.Config, sel device.Selector) (backup.Observations, error) {
	latest := a.snapshotID == "" && c.Source == store.LatestDir(c.BackupDir)
	profile, err := a.profile(ctx, c, latest)
	if err != nil {
		return backup.Observations{}, err
	}
	if profile != nil {
		c.BackupDir = bootstrap.EnvironmentCollectionDir(c.BackupDir, profile.Name)
	}
	if latest || profile != nil {
		path, err := backup.LatestAttempt(ctx, c.BackupDir)
		switch {
		case err == nil:
			c.Source = path
		case !errors.Is(err, fs.ErrNotExist):
			return backup.Observations{}, runError(err)
		case profile != nil:
			app, err := a.buildConfig(ctx, c, profile)
			if err != nil {
				return backup.Observations{}, err
			}
			return selectedObservations(ctx, app, sel)
		}
	}
	if sel.Empty() {
		idx, err := backup.Open(ctx, c.Source)
		if err != nil {
			return backup.Observations{}, fmt.Errorf("%w：无法读取配置备份，请先运行 baseline collect：%w", errRuntime, err)
		}
		if len(idx.Records()) > 0 {
			status, err := idx.VerifiedObservations(ctx, nil)
			return status, runError(err)
		}
	}
	app, err := bootstrap.Build(c, slog.New(slog.DiscardHandler))
	if err != nil {
		return backup.Observations{}, err
	}
	status, err := selectedObservations(ctx, app, sel)
	if sel.Empty() && errors.Is(err, workflow.ErrNoTargets) {
		return backup.Observations{Path: c.Source, Records: []backup.Record{}}, nil
	}
	return status, err
}

func selectedObservations(ctx context.Context, app *bootstrap.App, sel device.Selector) (backup.Observations, error) {
	devices, err := app.Runner.Devices(ctx, sel)
	if err != nil {
		return backup.Observations{}, fmt.Errorf("%w：%w", errRuntime, err)
	}
	if devices == nil {
		devices = []device.Device{}
	}
	return app.Observations(ctx, devices, nil)
}

func writeStatus(out io.Writer, status backup.Observations) error {
	w := bufio.NewWriter(out)
	fmt.Fprintf(w, "采集目录 %s\n配置备份 %d/%d 台\n", sanitize(status.Path), status.Counts.Available, status.Counts.Selected)
	if !status.Newest.IsZero() {
		fmt.Fprintf(w, "最近观测 %s\n", status.Newest.Local().Format("2006-01-02 15:04:05"))
	}
	for _, r := range status.Records {
		if r.Reason != "" {
			fmt.Fprintf(w, "%s(%s)  %s\n", sanitize(r.Name), r.Host, r.Reason)
		}
	}
	return w.Flush()
}
