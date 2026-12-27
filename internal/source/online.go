package source

import (
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/gatework/netops/v2/device"
)

// InventoryFile preserves the selected devices for offline policy resolution.
const InventoryFile = "baseline-devices.json"

func batchInventory(root string) (*device.Inventory, error) {
	entry, err := os.Lstat(filepath.Join(root, InventoryFile))
	if err != nil {
		return nil, err
	}
	if !entry.Mode().IsRegular() {
		return nil, fs.ErrInvalid
	}
	f, err := os.OpenInRoot(root, InventoryFile)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	const limit = 64 << 20
	if !os.SameFile(entry, info) || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fs.ErrInvalid
	}
	body, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	var devices []device.Device
	if len(body) > limit || json.Unmarshal(body, &devices) != nil {
		return nil, fs.ErrInvalid
	}
	inv, rep := device.New(devices)
	if len(rep.Rejected) > 0 {
		return nil, fs.ErrInvalid
	}
	return inv, nil
}
