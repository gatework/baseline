package inventory

import (
	"errors"

	"github.com/gatework/netops/v2/device"
)

// ErrNoTargets is a valid selection with an empty intersection with the inventory.
var ErrNoTargets = errors.New("当前范围内没有匹配的设备")

// Targets applies the shared selector without widening an empty match.
func Targets(selector device.Selector, candidates []device.Device) ([]device.Device, error) {
	var targets []device.Device
	for _, target := range candidates {
		if selector.Match(target) {
			targets = append(targets, target)
		}
	}
	if len(targets) == 0 {
		return nil, ErrNoTargets
	}
	return targets, nil
}
