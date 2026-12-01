package cli

import (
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
)

func (a *app) collectionStatus() *cobra.Command {
	group := &cobra.Command{Use: "collection", Short: "查看采集证据"}
	group.AddCommand(&cobra.Command{Use: "status", Short: "查看配置备份的观测时间、覆盖范围和失败原因", Args: cobra.NoArgs, RunE: a.status})
	return group
}

func (a *app) status(cmd *cobra.Command, _ []string) error {
	c, err := a.load(cmd.Context())
	if err != nil {
		return err
	}
	sel, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return err
	}
	path := c.Source
	if !cmd.Flags().Changed("source") && c.Source == store.LatestDir(c.BackupDir) {
		attempt, err := backup.LatestAttempt(cmd.Context(), c.BackupDir)
		if err == nil {
			path = attempt
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w：%w", errRuntime, err)
		}
	}
	var status backup.Observations
	if sel.Empty() {
		idx, err := backup.Open(cmd.Context(), path)
		if err != nil {
			return fmt.Errorf("%w：无法读取配置备份，请先运行 baseline collect：%w", errRuntime, err)
		}
		status, err = idx.VerifiedObservations(cmd.Context(), nil)
		if err != nil {
			return err
		}
	} else {
		status, err = selectedObservations(cmd.Context(), c, path, sel)
		if err != nil {
			return err
		}
	}
	if a.json {
		err = ncli.WriteCommandResult(cmd, status, nil)
	} else {
		writeStatus(cmd.OutOrStdout(), status)
	}
	if err != nil {
		return err
	}
	if status.Counts.Selected == 0 || status.Counts.Available != status.Counts.Selected {
		return errIncomplete
	}
	return nil
}
func selectedObservations(ctx context.Context, c bootstrap.Config, path string, sel device.Selector) (backup.Observations, error) {
	c.Source = path
	app, err := bootstrap.Build(c, slog.New(slog.DiscardHandler))
	if err != nil {
		return backup.Observations{}, err
	}
	devices, err := app.Runner.Devices(ctx, sel)
	if err != nil {
		return backup.Observations{}, fmt.Errorf("%w：%w", errRuntime, err)
	}
	if devices == nil {
		devices = []device.Device{}
	}
	return app.Source.VerifiedObservations(ctx, devices)
}

func writeStatus(w io.Writer, status backup.Observations) {
	fmt.Fprintf(w, "采集目录 %s\n配置备份 %d/%d 台\n", sanitize(status.Path), status.Counts.Available, status.Counts.Selected)
	if !status.Newest.IsZero() {
		fmt.Fprintf(w, "最近观测 %s\n", status.Newest.Local().Format("2006-01-02 15:04:05"))
	}
	for _, r := range status.Records {
		if r.Reason != "" {
			fmt.Fprintf(w, "%s(%s)  %s\n", sanitize(r.Name), r.Host, r.Reason)
		}
	}
}
