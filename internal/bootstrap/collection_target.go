package bootstrap

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/report"
	"github.com/gatework/baseline/vendors"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/environment"
)

// ErrMissingConfiguration means a fixed batch cannot supply the requested device's configuration.
var ErrMissingConfiguration = errors.New("采集批次缺少可核验的设备配置")

// ConfigurationOutput binds the command, receipt, body and inventory identity.
func ConfigurationOutput(req replay.Request) (output capture.Output, id, gap string) {
	if req.Member.Device.Validate() != nil || cache.DeviceKey(req.Member.Device, req.Member.Device.Labels["view"]) != req.DeviceKey {
		return capture.Output{}, "", "identity_mismatch"
	}
	c, ids, gaps := req.Select([]string{"running-config"})
	if len(gaps) != 0 {
		return capture.Output{}, "", gaps[0]
	}
	if len(ids) != 1 || len(c.Outputs) != 1 || !report.ConfigurationReceipt(req.Member.Receipt, c.Outputs[0].RecordedAt) {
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

// CollectionTarget opens only the specified immutable batch, with no live or latest fallback.
func CollectionTarget(ctx context.Context, cfg Config, root, env, batch, key string) (workflow.Target, error) {
	path, err := environment.Path(root, env)
	if err != nil {
		return workflow.Target{}, ErrMissingConfiguration
	}
	ref := environment.CollectionRef{Environment: env, Module: Name, ID: batch}
	m, err := environment.PinnedMember(ctx, path, ref, key)
	if err != nil {
		return workflow.Target{}, ErrMissingConfiguration
	}
	raw, src, err := collectionConfiguration(m.Member, ref, path, key)
	if err != nil || vendors.New(cfg.Vendors).ConflictingDialect(m.Device) {
		return workflow.Target{}, ErrMissingConfiguration
	}
	target := workflow.Target{Device: m.Device, Source: src, Read: func(ctx context.Context) (string, report.Source, error) { return raw, src, ctx.Err() }}
	return target, ctx.Err()
}

func collectionConfiguration(m environment.Member, ref environment.CollectionRef, path, key string) (string, report.Source, error) {
	req := replay.Request{Member: m, DeviceKey: key, Ref: ref, Path: path}
	output, _, gap := ConfigurationOutput(req)
	if gap != "" {
		return "", report.Source{Status: backup.StatusMissing, Reason: gap}, ErrMissingConfiguration
	}
	raw := output.Raw
	src := report.Source{
		Status: backup.StatusAvailable, BatchID: ref.ID, Environment: ref.Environment,
		TimeBasis: report.TimeObservation, Origin: m.Receipt.Source, Identity: m.Receipt.Identity, CapturedAt: output.RecordedAt,
		Digest: evidence.DigestString(raw), Bytes: int64(len(raw)), Cached: m.Receipt.Source != cache.SourceCollected,
		Attempt: &cache.Status{Receipt: &m.Receipt},
	}
	return raw, src, nil
}
