package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

// A saved review is private to its environment. Preserve a bounded summary
// independent of the evidence archive and the current policy. No raw policy
// document belongs in the CLI output.
type standardSave struct {
	Before        *previousRequirements `json:"local_previous,omitempty"`
	By            string                `json:"saved_by"`
	At            time.Time             `json:"saved_at"`
	Change        string                `json:"local_change"`
	Devices       int                   `json:"devices"`
	Affected      int                   `json:"affected_devices"`
	Relaxations   int                   `json:"relaxations"`
	Exceptions    int                   `json:"exception_changes"`
	Counts        map[string]int        `json:"counts"`
	Applicability ImpactApplicability   `json:"applicability"`
	Plans         []PlanImpact          `json:"plans,omitempty"`
}

type standardVersion struct {
	*standardSave
	expires       string
	Environment   string               `json:"environment"`
	Name          string               `json:"name"`
	State         string               `json:"state"`
	Scope         string               `json:"local_scope"`
	Check         string               `json:"check"`
	Snapshot      string               `json:"snapshot_id"`
	Previous      evidence.Digest      `json:"previous_sha256"`
	Candidate     evidence.Digest      `json:"candidate_sha256"`
	Preview       evidence.Digest      `json:"preview_sha256"`
	EvaluatedOn   string               `json:"evaluated_on,omitempty"`
	From          string               `json:"from,omitempty"`
	PlansReviewed bool                 `json:"plans_reviewed"`
	Published     *StandardPublication `json:"publication,omitempty"`
	RolledBack    *StandardPublication `json:"rollback,omitempty"`
}

func (a *app) standardActor(ctx context.Context) (string, error) {
	if !a.localStandards() {
		// A shared service account cannot attest a human identity.
		if principal := operator.ManagedActor(ctx); principal != "" {
			return "managed:" + principal, nil
		}
		return "linked:unattributed", nil
	}
	u, err := user.Current()
	if err != nil || u.Uid == "" {
		return "", usageError("无法确定本机操作人，请核对当前系统用户")
	}
	return "uid:" + u.Uid, nil
}

func publicationPath(base string, rollback bool) string {
	if rollback {
		return base + ".restored.json"
	}
	return base + ".published.json"
}

func checkPublicationSlot(base string, rollback bool) error {
	_, err := os.Lstat(publicationPath(base, rollback))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return runError(err)
	}
	return usageError("已有完成记录，不能重复执行，请用 standard show --name 核对")
}

func (a *app) readPublication(ctx context.Context, base string, r standardRecord, rollback bool) (*StandardPublication, error) {
	path := publicationPath(base, rollback)
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, nil //nolint:nilnil // An absent completion receipt explicitly means the action is unconfirmed.
	}
	var entry StandardPublication
	if err := a.readStandardRecord(ctx, path, &entry); err != nil {
		return nil, err
	}
	from, to := r.Formal, r.Candidate
	if rollback {
		from, to = to, from
	}
	if entry.Name != r.Name || entry.Environment != r.Edit.Environment || entry.Rollback != rollback ||
		entry.Previous != from || entry.Current != to || entry.Actor == "" || entry.EffectiveAt.IsZero() || entry.Ticket == "" {
		return nil, usageError("完成记录与候选版本不符，请核对工单")
	}
	return &entry, nil
}

func (a *app) standardVersion(ctx context.Context, base string, r standardRecord) (standardVersion, error) {
	v := standardVersion{expires: r.Edit.Expires, Environment: r.Edit.Environment, Name: r.Name, Scope: r.Edit.Scope, Check: r.Edit.Check, Snapshot: r.Edit.Snapshot,
		Previous: r.Formal, Candidate: r.Candidate, Preview: r.Preview, standardSave: r.Saved, State: "draft",
		EvaluatedOn: r.EvaluatedOn, From: r.Edit.From, PlansReviewed: len(r.Edit.ReviewPlans) > 0}
	var err error
	v.Published, err = a.readPublication(ctx, base, r, false)
	if err != nil {
		return v, err
	}
	v.RolledBack, err = a.readPublication(ctx, base, r, true)
	if err != nil {
		return v, err
	}
	// A before-image or rollback intent is not a success receipt. This also
	// keeps historical pre-receipt candidates from implying verified success.
	if v.RolledBack != nil {
		v.State = "rolled_back"
	} else if _, err := os.Lstat(base + ".rollback.json"); err == nil {
		v.State = "rollback_unconfirmed"
	} else if !errors.Is(err, fs.ErrNotExist) {
		return v, runError(err)
	} else if v.Published != nil {
		v.State = "published"
	} else if _, err := os.Lstat(base + ".before.json"); err == nil {
		v.State = "publication_unconfirmed"
	} else if !errors.Is(err, fs.ErrNotExist) {
		return v, runError(err)
	}
	return v, nil
}

func (v standardVersion) latest() time.Time {
	if v.RolledBack != nil {
		return v.RolledBack.EffectiveAt
	}
	if v.Published != nil {
		return v.Published.EffectiveAt
	}
	if v.standardSave != nil {
		return v.At
	}
	return time.Time{}
}

func (v standardVersion) write(w io.Writer, detail bool) {
	labels := map[string]string{"draft": "已保存", "published": "已发布", "rolled_back": "已回退", "publication_unconfirmed": "发布结果待核实", "rollback_unconfirmed": "回退结果待核实"}
	fmt.Fprintf(w, "%s  %s  %s  %s\n", v.Name, labels[v.State], term.SingleLine(v.Scope), term.SingleLine(v.Check))
	if v.standardSave != nil {
		fmt.Fprintf(w, "  保存 %s  操作人 %s  涉及 %d 台  受影响 %d 台  放宽 %d 项  豁免变化 %d 条\n", v.At.Local().Format(time.DateTime), term.SingleLine(v.By), v.Devices, v.Affected, v.Relaxations, v.Exceptions)
		if detail {
			v.Before.write(w)
			fmt.Fprintf(w, "  变更 %s\n", standardTarget(v.Change, v.expires))
			for _, plan := range v.Plans {
				fmt.Fprintf(w, textReviewedPlanImpact, term.SingleLine(plan.Digest), plan.Affected, plan.Unknown)
			}
		}
	}
	for _, event := range []*StandardPublication{v.Published, v.RolledBack} {
		if event == nil {
			continue
		}
		action := "发布"
		if event.Rollback {
			action = "回退"
		}
		fmt.Fprintf(w, "  %s %s  操作人 %s  工单 %s\n", action, event.EffectiveAt.Local().Format(time.DateTime), term.SingleLine(event.Actor), term.SingleLine(event.Ticket))
	}
	if detail {
		if v.From != "" {
			fmt.Fprintf(w, textOriginalDraft, term.SingleLine(v.From))
		}
		if v.EvaluatedOn != "" {
			fmt.Fprintf(w, textDraftDate, term.SingleLine(v.EvaluatedOn))
		}
		if !v.PlansReviewed {
			fmt.Fprintln(w, textStandardPlansUnchecked)
		}
		fmt.Fprintf(w, "  原标准 %s  候选 %s\n  历史记录仅供核对，当前要求请用 standard show 查看。\n", v.Previous, v.Candidate)
	}
}

func (a *app) showStandardHistory(cmd *cobra.Command, o standardOptions, v standardVersion) error {
	if o.page.offset != 0 || o.page.layerOffset != 0 || o.page.revision != "" || cmd.Flags().Changed("limit") {
		return usageError("历史记录保留当时的变更摘要，不支持试算续页")
	}
	if a.json {
		return writeResult(cmd, v)
	}
	v.write(cmd.OutOrStdout(), true)
	return nil
}

func (a *app) standardHistory(cmd *cobra.Command, o standardOptions) error {
	if !a.localStandards() || a.snapshotID != "" || len(a.read.Select)+len(a.read.Exclude) != 0 || o.page.offset < 0 || o.page.limit < 1 || o.page.limit > 100 {
		return usageError("历史按本机环境查询，不指定快照或选择器，每页 1–100 条，起点须非负")
	}
	ctx := cmd.Context()
	env, err := a.standardEnvironment(ctx)
	if err != nil {
		return err
	}
	rows, err := a.readVersions(ctx, env)
	if err != nil {
		return err
	}
	if o.page.offset > len(rows) {
		return usageError("历史分页超出记录总数")
	}
	end := min(o.page.offset+o.page.limit, len(rows))
	out := struct {
		Environment string            `json:"environment"`
		Total       int               `json:"total"`
		Next        int               `json:"next_offset,omitempty"`
		Versions    []standardVersion `json:"versions"`
	}{Environment: env, Total: len(rows), Versions: rows[o.page.offset:end]}
	if end < len(rows) {
		out.Next = end
	}
	if a.json {
		return writeResult(cmd, out)
	}
	w := cmd.OutOrStdout()
	fmt.Fprintf(w, "环境 %s  共 %d 条记录  请用 standard show --name 名称 核对详情\n", env, out.Total)
	for _, v := range out.Versions {
		v.write(w, false)
	}
	if out.Next > 0 {
		fmt.Fprintf(w, "下一页 --offset %d\n", out.Next)
	}
	return nil
}

func (a *app) standardEntries(env string) (string, []os.DirEntry, error) {
	placeholder, err := a.standardPath(env, "history")
	if err != nil {
		return "", nil, err
	}
	dir := filepath.Dir(placeholder)
	files, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return dir, []os.DirEntry{}, nil
	}
	if err != nil {
		return "", nil, runError(err)
	}
	return dir, files, nil
}

func (a *app) readVersions(ctx context.Context, env string) ([]standardVersion, error) {
	rows := []standardVersion{}
	dir, files, err := a.standardEntries(env)
	if err != nil {
		return nil, err
	}
	for _, file := range files {
		name, ok := strings.CutSuffix(file.Name(), ".json")
		if !ok || !validReportName(name) {
			continue
		}
		var r standardRecord
		if err := a.readStandardRecord(ctx, filepath.Join(dir, file.Name()), &r); err != nil {
			return nil, err
		}
		if r.Edit.Environment != env || r.Name != name {
			return nil, usageError("候选名称或环境不一致")
		}
		v, err := a.standardVersion(ctx, filepath.Join(dir, name), r)
		if err != nil {
			return nil, err
		}
		rows = append(rows, v)
	}
	slices.SortFunc(rows, func(a, b standardVersion) int {
		return cmp.Or(b.latest().Compare(a.latest()), strings.Compare(a.Name, b.Name))
	})
	return rows, nil
}
