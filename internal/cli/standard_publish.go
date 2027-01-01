package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cli/settings"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/disk"
	"github.com/gatework/netops/v2/term"
)

type standardRecord struct {
	Name           string          `json:"name"`
	Edit           standardEdit    `json:"edit"`
	Formal         evidence.Digest `json:"formal"`
	Candidate      evidence.Digest `json:"candidate"`
	Preview        evidence.Digest `json:"preview"`
	Saved          *standardSave   `json:"saved,omitempty"`
	PreviewVersion int             `json:"preview_version,omitempty"`
	EvaluatedOn    string          `json:"evaluated_on,omitempty"`
}

type standardBackup struct {
	Receipt  StandardPublication `json:"receipt"`
	Before   []byte              `json:"before"`
	After    evidence.Digest     `json:"after"`
	Settings evidence.Digest     `json:"settings"`
	Inline   bool                `json:"inline"`
}

func (a *app) standardPath(env, name string) (string, error) {
	layout := a.runtimeEnv()
	root := layout.Paths(env).Changes()
	if env == "" || root == "" || !validReportName(name) {
		return "", usageError("请核对环境及候选名称")
	}
	path := filepath.Join(root, "standards", name)
	if err := nboot.CheckManagedPath(layout.DataRoot(), path+".json"); err != nil {
		return "", err
	}
	return path, nil
}

func (a *app) saveStandard(ctx context.Context, p StandardPreview, trial standardTrial) error {
	base, err := a.standardPath(p.Environment, p.Name)
	if err != nil {
		return err
	}
	actor, err := a.standardActor(ctx)
	if err != nil {
		return err
	}
	record := standardRecord{Name: p.Name, Edit: trial.edit, Formal: p.StandardDigest, Candidate: p.CandidateDigest, Preview: p.PreviewDigest,
		PreviewVersion: standardPreviewVersion, EvaluatedOn: trial.evaluatedOn,
		Saved: &standardSave{By: actor, At: a.env.Now().UTC(), Change: trial.change, Before: trial.before, Devices: p.Devices,
			Affected: p.Impact.AffectedDevices, Relaxations: p.Impact.Relaxations, Exceptions: p.Impact.ExceptionChanges,
			Counts: p.Impact.Counts, Applicability: p.Impact.Applicability, Plans: p.Impact.Plans}}
	return installStandard(ctx, base+".json", record)
}

func installStandard(ctx context.Context, path string, value any) error {
	body, err := json.Marshal(value)
	if err != nil {
		return runError(err)
	}
	if len(body) > 2*nboot.MaxFileBytes {
		return usageError("候选记录过长，请缩短理由或缩小试算范围")
	}
	if err := settings.InstallCopy(ctx, path, body, false, false); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return usageError("同名候选或发布记录已存在，请核对当前标准并使用新名称")
		}
		return runError(err)
	}
	return nil
}

func (a *app) readStandardRecord(ctx context.Context, path string, out any) error {
	if err := nboot.CheckManagedPath(a.runtimeEnv().DataRoot(), path); err != nil {
		return err
	}
	body, _, err := disk.ReadFile(ctx, path, 2*nboot.MaxFileBytes)
	if err != nil {
		return runError(err)
	}
	if json.Unmarshal(body, out) != nil {
		return usageError("候选或发布记录损坏，请重新核对")
	}
	canonical, err := json.Marshal(out)
	if err != nil || !bytes.Equal(body, canonical) {
		return usageError("候选记录内容不完整")
	}
	return nil
}

func (a *app) publishStandard(cmd *cobra.Command, o standardOptions) error {
	if !a.localStandards() || a.snapshotID != "" || len(a.read.Select)+len(a.read.Exclude) != 0 {
		return usageError("发布仅支持本机，沿用候选的快照和范围")
	}
	if o.ticket == "" || strings.TrimSpace(o.ticket) != o.ticket || o.ticket == "TICKET_ID" || len(o.ticket) > 128 ||
		term.SingleLine(o.ticket) != o.ticket || !evidence.Digest(o.confirm).Valid() {
		return usageError("发布或回退必须提供 --ticket 工单号和 --confirm 完整摘要")
	}
	ctx := cmd.Context()
	_, env, inv, err := a.snapshotInventory(ctx)
	if err != nil {
		return err
	}
	if inv == nil {
		return usageError("请指定正式标准所属环境")
	}
	base, err := a.standardPath(env, o.name)
	if err != nil {
		return err
	}
	var record standardRecord
	if err := a.readStandardRecord(ctx, base+".json", &record); err != nil {
		return err
	}
	confirm := record.Candidate
	if o.rollback {
		confirm = record.Formal
	}
	if record.Edit.Environment != env || record.Name != o.name || string(confirm) != o.confirm || !record.Preview.Valid() {
		return usageError("候选名称、环境或确认摘要不符")
	}
	lock, err := disk.Lock(ctx, filepath.Join(filepath.Dir(base), "publish.lock"), 0)
	if err != nil {
		return runError(err)
	}
	defer func() { _ = lock.Close() }()
	// Reload the settings under the writer lock before any replay or restore.
	a.resolved = nil
	actor, err := a.standardActor(ctx)
	if err != nil {
		return err
	}
	receipt := StandardPublication{Environment: env, Name: o.name, Rollback: o.rollback, Ticket: o.ticket, Previous: record.Formal, Current: record.Candidate, Actor: actor}
	if err := checkPublicationSlot(base, receipt.Rollback); err != nil {
		return err
	}
	if o.rollback {
		receipt.Previous, receipt.Current = receipt.Current, receipt.Previous
		err = a.restoreStandard(ctx, base, receipt)
	} else {
		err = a.installCandidate(ctx, base, receipt, record)
	}
	if err != nil {
		return err
	}
	receipt.EffectiveAt = a.env.Now().UTC()
	if err := installStandard(ctx, publicationPath(base, receipt.Rollback), receipt); err != nil {
		return runError(fmt.Errorf("正式文件已经替换，但完成记录未写入。请核对正式标准和工单，勿重复执行: %w", err))
	}
	if a.json {
		return writeResult(cmd, receipt)
	}
	action := "发布"
	if o.rollback {
		action = "回退"
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "已%s正式标准 %s，工单 %s。当前摘要 %s，原摘要 %s。未连接设备。\n", action, o.name, o.ticket, receipt.Current, receipt.Previous)
	return runError(err)
}

func (a *app) installCandidate(ctx context.Context, base string, receipt StandardPublication, r standardRecord) error {
	trial, err := a.reviewedTrial(ctx, r)
	if err != nil {
		return err
	}
	s := trial.document
	if err := s.writable(a.runtimeEnv()); err != nil {
		return err
	}
	backup := standardBackup{Receipt: receipt, Before: s.original, After: evidence.DigestOf(trial.updated), Settings: evidence.DigestOf(s.settings.Body), Inline: s.inline}
	if _, err := os.Lstat(base + ".rollback.json"); !errors.Is(err, fs.ErrNotExist) {
		return usageError("该候选已有回退记录，请核对当前标准，不可重用旧发布记录")
	}
	if err := a.prepareStandardWrite(ctx, base+".before.json", backup); err != nil {
		return err
	}
	return s.replace(ctx, trial.updated)
}

func (a *app) restoreStandard(ctx context.Context, base string, receipt StandardPublication) error {
	var backup standardBackup
	if err := a.readStandardRecord(ctx, base+".before.json", &backup); err != nil {
		return err
	}
	r := backup.Receipt
	if r.Environment != receipt.Environment || r.Name != receipt.Name || r.Current != receipt.Previous ||
		r.Previous != receipt.Current || r.Rollback || r.Ticket == receipt.Ticket {
		return usageError("回退工单必须独立，且发布记录与当前环境、候选及标准一致")
	}
	cfg, err := a.inspectionSettings(ctx)
	if err != nil {
		return err
	}
	cfg.Environment = receipt.Environment
	s, err := a.standardSource(ctx, cfg, receipt.Previous)
	if err != nil {
		return err
	}
	if err := s.writable(a.runtimeEnv()); err != nil {
		return err
	}
	if s.inline != backup.Inline || evidence.DigestOf(s.original) != backup.After || len(backup.Before) > nboot.MaxFileBytes {
		return usageError("当前设置与发布时不一致，禁止回退")
	}
	original, settingsBody := backup.Before, s.settings.Body
	if s.inline {
		settingsBody = backup.Before
		original, err = inlineStandard(backup.Before)
		if err != nil {
			return err
		}
	}
	if evidence.DigestOf(original) != receipt.Current || evidence.DigestOf(settingsBody) != backup.Settings {
		return usageError("回退副本与原标准不符")
	}
	if err := a.prepareStandardWrite(ctx, base+".rollback.json", receipt); err != nil {
		return err
	}
	return s.replace(ctx, backup.Before)
}

func (s standardDocument) replace(ctx context.Context, body []byte) error {
	for _, doc := range []nboot.SettingsFile{s.settings, {Path: s.path, Body: s.original}} {
		current, _, err := nboot.ReadFile(ctx, doc.Path, false)
		if err != nil || !bytes.Equal(current, doc.Body) {
			return usageError("文件已变化，请重新核对标准，未执行替换")
		}
	}
	receipt, err := disk.WriteFile(ctx, s.path, body)
	if err != nil {
		if receipt.Committed {
			return runError(errors.New("文件已经替换，但目录未确认持久化，请核对当前正式标准，勿重复执行"))
		}
		return runError(fmt.Errorf("未完成文件替换，请用 standard show 核对当前摘要。若仍为原版本，可沿用同一工单和摘要重试: %w", err))
	}
	return nil
}

// A preserved before-image or rollback intent is not proof of publication.
// A failed replacement can be retried only after fresh replay, under the
// writer lock, with exactly the same file, ticket and reviewed content.
// replace separately checks that the target file is still the original.
func (a *app) prepareStandardWrite(ctx context.Context, path string, v any) error {
	if err := nboot.CheckManagedPath(a.runtimeEnv().DataRoot(), path); err != nil {
		return err
	}
	data, err := json.Marshal(v)
	if err != nil {
		return runError(err)
	}
	err = settings.InstallCopy(ctx, path, data, false, false)
	if !errors.Is(err, fs.ErrExist) {
		if err != nil {
			return runError(fmt.Errorf("未能持久保存变更前记录，正式文件未替换。请核对后沿用原工单重试: %w", err))
		}
		return nil
	}
	existing, _, err := disk.ReadFile(ctx, path, 2*nboot.MaxFileBytes)
	if err != nil || !bytes.Equal(existing, data) {
		return usageError("已存在不同工单或内容的发布记录，未替换正式文件。请核对当前标准和原工单")
	}
	return runError(disk.SyncDir(filepath.Dir(path)))
}
