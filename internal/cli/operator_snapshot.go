package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"

	"github.com/spf13/cobra"

	"github.com/gatework/baseline/internal/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/snapshot"
)

func (a *app) scopeSnapshots(group *cobra.Command) {
	list, _, _ := group.Find([]string{"list"})
	var kind string
	list.Flags().StringVar(&kind, "kind", "configuration", "固定证据类型：configuration 或 runtime")
	list.RunE = func(cmd *cobra.Command, _ []string) error { return a.snapshotList(cmd, kind) }
	if a.env.OperatorEnvironment == "" {
		return
	}
	show, _, _ := group.Find([]string{"show"})
	show.RunE = func(cmd *cobra.Command, args []string) error { return a.snapshotShow(cmd, args[0]) }
}

func (a *app) snapshotInventory(ctx context.Context) (string, string, *device.Inventory, error) {
	cfg, err := a.settings(ctx)
	if err != nil {
		return "", "", nil, err
	}
	profile, err := a.runtimeEnv().ReadEnvironment(ctx, a.read.Environment, cfg.Environment)
	if a.env.OperatorEnvironment == "default" && errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if err != nil || profile == nil {
		return "", "", nil, err
	}
	inv, err := inventory.ReadFile(ctx, profile.Inventory)
	return profile.Storage().Snapshots, profile.Name, inv, err
}

func (a *app) snapshotList(cmd *cobra.Command, kind string) error {
	if a.read.Live || a.snapshotID != "" {
		return usageError("快照列表与 --live 或 --snapshot 冲突")
	}
	if kind != "configuration" && kind != "runtime" {
		return usageError("不支持的快照类型")
	}
	dir, name, inv, err := a.snapshotInventory(cmd.Context())
	if err != nil {
		return err
	}
	sel, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return err
	}
	if inv == nil && a.env.OperatorEnvironment == "" {
		return usageError("请使用 --environment 指定设备环境")
	}
	ids := []string{}
	if inv != nil {
		candidates, err := snapshot.SetIDsAt(dir)
		if err != nil {
			return err
		}
		for _, id := range candidates {
			set, err := snapshot.OpenSetAt(cmd.Context(), dir, id)
			if err != nil {
				return err
			}
			if set.Manifest.Kind == kind && set.Manifest.Environment == name && matchesSnapshotInventory(inv, set, sel, a.resolved.Classify) {
				ids = append(ids, id)
			}
		}
	}
	if !a.json {
		for _, id := range ids {
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), id); err != nil {
				return err
			}
		}
		return nil
	}
	return writeResult(cmd, ids)
}

func matchesSnapshotInventory(inv *device.Inventory, set *snapshot.Set, sel device.Selector, classify func(device.Device) device.Device) bool {
	matched := false
	for _, m := range set.Manifest.Members {
		if !currentDevice(inv, m.Device) {
			return false
		}
		matched = matched || sel.Match(classify(m.Device))
	}
	return matched
}

func currentDevice(inv *device.Inventory, d device.Device) bool {
	now, ok := inv.ByAddr(d.Mgmt)
	return ok && now.ID == d.ID && now.Platform == d.Platform && now.Labels["view"] == d.Labels["view"]
}

type configurationMember struct {
	snapshot.Member
	Configuration       backup.Status `json:"configuration_status"`
	ConfigurationDigest string        `json:"configuration_sha256,omitempty"`
}

type snapshotResult struct {
	ID          string                `json:"snapshot_id"`
	Kind        string                `json:"kind"`
	Environment string                `json:"environment"`
	Counts      backup.Counts         `json:"counts"`
	Members     []configurationMember `json:"members"`
}

func (a *app) snapshotShow(cmd *cobra.Command, id string) error {
	ctx := cmd.Context()
	dir, name, inv, err := a.snapshotInventory(ctx)
	if err != nil {
		return err
	}
	if inv == nil {
		return ncli.ErrNoData
	}
	set, err := snapshot.OpenBoundSetAt(ctx, dir, name, id, inv)
	if errors.Is(err, fs.ErrNotExist) {
		return ncli.ErrNoData
	}
	if err != nil {
		return err
	}
	sel, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return err
	}
	selected := make([]device.Device, 0)
	for _, d := range inv.All() {
		if sel.Match(a.resolved.Classify(d)) {
			selected = append(selected, d)
		}
	}
	if len(selected) == 0 {
		return ncli.ErrNoData
	}
	obs, err := bootstrap.SnapshotObservations(ctx, set, selected)
	if err != nil {
		return err
	}
	rows := []configurationMember{}
	byAddr := make(map[netip.Addr]backup.Record, len(obs.Records))
	for _, r := range obs.Records {
		byAddr[r.Host] = r
	}
	for _, m := range set.Manifest.Members {
		if r, ok := byAddr[m.Device.Mgmt]; ok {
			m.ObservedAt, m.Reason = r.CapturedAt, r.Reason
			if set.Manifest.Kind == "runtime" && !m.ObservedAt.IsZero() {
				m.TimeBasis = "recorded_at"
			}
			rows = append(rows, configurationMember{m, r.Status, r.Digest})
		}
	}
	err = writeResult(cmd, snapshotResult{id, set.Manifest.Kind, name, obs.Counts, rows})
	if err == nil && (len(rows) == 0 || obs.Counts.Available < len(rows)) {
		return ncli.ErrNoData
	}
	return err
}
