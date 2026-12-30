package bootstrap

import (
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gatework/baseline/vendors"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator/replay"
)

// ConfigurationOutput verifies a single configuration against its device and receipt.
func ConfigurationOutput(req replay.Request) (output capture.Output, id, gap string) {
	if req.Member.Device.Validate() != nil || cache.DeviceKey(req.Member.Device, req.Member.Device.Labels["view"]) != req.DeviceKey {
		return capture.Output{}, "", "identity_mismatch"
	}
	c, ids, gaps := req.Select([]string{"running-config"})
	if len(gaps) != 0 {
		return capture.Output{}, "", gaps[0]
	}
	if len(ids) != 1 || len(c.Outputs) != 1 || !ConfigurationReceipt(req.Member.Receipt, c.Outputs[0].RecordedAt) {
		return capture.Output{}, "", "invalid_configuration_receipt"
	}
	if !ValidConfigurationBody(c.Outputs[0].Raw) {
		return capture.Output{}, "", "invalid_configuration"
	}
	return c.Outputs[0], ids[0], ""
}

// ValidConfigurationBody checks the minimum text contract for replaying a
// stored assessment. It does not assert dialect or policy compliance.
func ValidConfigurationBody(raw string) bool {
	return utf8.ValidString(raw) && strings.TrimSpace(raw) != ""
}

// ConfigurationReceipt verifies a single persisted running configuration.
// Callers must also verify the command bytes against the capture.
func ConfigurationReceipt(r cache.Receipt, at time.Time) bool {
	if len(r.Dimensions) != 1 || !r.Stored || r.IdentityConflict() || r.Failure != "" || r.StorageFailure != "" || r.CloseFailure != "" || r.Source == cache.SourceFallback || at.IsZero() {
		return false
	}
	d := r.Dimensions[0]
	return d.Dimension == "configuration" && d.Status.Complete() && d.Source == r.Source && d.ObservedAt.Equal(at) &&
		d.MatchesCommand("running-config") && d.Commands[0].Failure == ""
}

// DialectConflict checks an archived device using the current policy aliases.
func (c *Config) DialectConflict(d device.Device) bool {
	return DialectConflict(vendors.New(c.Vendors), d)
}

// DialectConflict checks known inventory keys before applying vendor defaults. Use
// the same registry as the caller, including any explicit assessment aliases.
// An unknown key leaves the ordinary platform or text fallback available.
func DialectConflict(reg *vendors.Registry, d device.Device) bool {
	if d.Vendor == "" || d.Platform == "" {
		return false
	}
	vendor, knownVendor := reg.For(device.Device{Vendor: d.Vendor}, "")
	platform, knownPlatform := reg.For(device.Device{Platform: d.Platform}, "")
	return knownVendor && knownPlatform && vendor.Vendor() != platform.Vendor()
}
