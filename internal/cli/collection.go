package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/cache"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/workflow"
)

func (a *app) status(cmd *cobra.Command, _ []string) error {
	if a.read.Live {
		return fmt.Errorf("%w：cache status 读取归档，请使用 collect 采集设备", ncli.ErrUsage)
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
		if c.Pinned == nil {
			err = writeResult(cmd, status)
		} else {
			type record struct {
				backup.Record
				Device device.Device `json:"device"`
			}
			records := make([]record, 0, len(status.Records))
			ids := map[netip.Addr]device.Device{}
			for _, m := range c.Pinned.Manifest.Members {
				ids[m.Device.Mgmt] = m.Device
			}
			for _, r := range status.Records {
				records = append(records, record{r, ids[r.Host]})
			}
			err = writeResult(cmd, struct {
				backup.Observations
				Environment string   `json:"environment"`
				Snapshot    string   `json:"snapshot_id"`
				Records     []record `json:"records"`
			}{status, c.Environment, c.Snapshot, records})
		}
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
	if profile != nil && a.runtimeEnv().Managed() {
		c.BindCollections(a.runtimeEnv().Paths(profile.Name))
	} else if profile != nil {
		c.BackupDir = bootstrap.EnvironmentCollectionDir(a.runtimeEnv(), c.BackupDir, profile.Name)
	}
	if latest || profile != nil {
		path, err := backup.LatestAttempt(ctx, c.Batches())
		switch {
		case err == nil:
			c.Source = path
		case !errors.Is(err, fs.ErrNotExist):
			return backup.Observations{}, runError(err)
		case profile != nil:
			app, err := bootstrap.BuildEnvironment(ctx, c, a.runtimeEnv(), *profile, cache.ModeOffline, c.Logger, a.env.Now)
			if err != nil {
				return backup.Observations{}, err
			}
			return selectedObservations(ctx, app, sel)
		}
	}
	if sel.Empty() && c.Pinned == nil {
		idx, err := bootstrap.OpenArchive(ctx, c.Source)
		if err != nil {
			return backup.Observations{}, fmt.Errorf("%w：无法读取配置备份，请先运行 baseline collect：%w", errRuntime, err)
		}
		if len(idx.Records()) > 0 {
			status, err := idx.VerifiedObservations(ctx, nil)
			return status, runError(err)
		}
	}
	app, err := bootstrap.BuildAt(ctx, c, c.Logger, a.env.Now)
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
