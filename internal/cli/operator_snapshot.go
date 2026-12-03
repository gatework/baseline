package cli

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"

	"github.com/spf13/cobra"

	"github.com/gatework/baseline/internal/bootstrap"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/inventory"
	"github.com/gatework/netops/store/backup"
	"github.com/gatework/netops/store/snapshot"
)

func (a *app) scopeSnapshots(group *cobra.Command) {
	list, _, _ := group.Find([]string{"list"})
	var kind string
	list.Flags().StringVar(&kind, "kind", "configuration", "固定证据类型：configuration 或 runtime")
	if a.env.OperatorEnvironment == "" {
		native := list.RunE
		list.RunE = func(cmd *cobra.Command, args []string) error {
			if !cmd.Flags().Changed("kind") {
				return native(cmd, args)
			}
			return a.snapshotList(cmd, kind)
		}
		return
	}
	list.RunE = func(cmd *cobra.Command, _ []string) error { return a.snapshotList(cmd, kind) }
	show, _, _ := group.Find([]string{"show"})
	show.RunE = func(cmd *cobra.Command, args []string) error { return a.snapshotShow(cmd, args[0]) }
}

func (a *app) snapshotInventory(ctx context.Context) (string, string, *device.Inventory, error) {
	name := a.env.OperatorEnvironment
	profile, err := a.operatorProfile(ctx)
	if name == "" {
		cfg, settingsErr := a.settings(ctx)
		if settingsErr != nil {
			return "", "", nil, settingsErr
		}
		profile, err = a.runtimeEnv().ReadEnvironment(ctx, a.read.Environment, cfg.Environment)
	}
	if err != nil || profile == nil {
		return "", "", nil, err
	}
	inv, err := inventory.ReadFile(ctx, profile.Inventory)
	return profile.CacheDir, profile.Name, inv, err
}

func (a *app) snapshotList(cmd *cobra.Command, kind string) error {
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
	ids := []string{}
	if inv != nil {
		candidates, err := snapshot.SetIDs(dir)
		if err != nil {
			return err
		}
		for _, id := range candidates {
			set, err := snapshot.OpenSet(cmd.Context(), dir, id)
			if err != nil {
				return err
			}
			if set.Manifest.Kind == kind && set.Manifest.Environment == name && matchesSnapshotInventory(inv, set, sel) {
				ids = append(ids, id)
			}
		}
	}
	return writeResult(cmd, ids)
}

func matchesSnapshotInventory(inv *device.Inventory, set *snapshot.Set, sel device.Selector) bool {
	matched := false
	for _, m := range set.Manifest.Members {
		if !currentDevice(inv, m.Device) {
			return false
		}
		matched = matched || sel.Match(m.Device)
	}
	return matched
}

func currentDevice(inv *device.Inventory, d device.Device) bool {
	now, ok := inv.ByAddr(d.Mgmt)
	return ok && now.ID == d.ID && now.Platform == d.Platform && now.Labels["view"] == d.Labels["view"]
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
	set, err := snapshot.OpenBoundSet(ctx, dir, name, id, inv)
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
	selected := inv.Select(sel)
	if len(selected) == 0 {
		return ncli.ErrNoData
	}
	obs, err := bootstrap.SnapshotObservations(ctx, set, selected)
	if err != nil {
		return err
	}
	type member struct {
		snapshot.Member
		Configuration       backup.Status `json:"configuration_status"`
		ConfigurationDigest string        `json:"configuration_sha256,omitempty"`
	}
	rows := []member{}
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
			rows = append(rows, member{m, r.Status, r.Digest})
		}
	}
	err = writeResult(cmd, map[string]any{"snapshot_id": id, "kind": set.Manifest.Kind, "environment": name, "members": rows, "counts": obs.Counts})
	if err == nil && (len(rows) == 0 || obs.Counts.Available < len(rows)) {
		return ncli.ErrNoData
	}
	return err
}
