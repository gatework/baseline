package cli

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/disk"
)

type shiftFile struct {
	File  string `json:"file"`
	SHA   string `json:"sha256"`
	Count int    `json:"records"`
}

type shiftManifest struct {
	Runtime *runtimeCounts `json:"runtime_pairing,omitempty"`
	Schema  string         `json:"schema"`
	At      time.Time      `json:"generated_at"`
	Before  shiftInfo      `json:"before"`
	After   shiftInfo      `json:"after"`
	Scope   shiftScope     `json:"scope"`
	Summary shiftCounts    `json:"summary"`
	Status  string         `json:"status"`
	Files   []shiftFile    `json:"files"`
}

// Only fixed codes, opaque identifiers and public rule names cross this
// boundary. Never serialize command options, local paths or report devices.
func (s *shiftResult) export(ctx context.Context, dir string) error {
	return publishDirectory(ctx, dir, func(tmp string) error {
		index := shiftManifest{Runtime: s.Runtime, Schema: "baseline.handoff.bundle.v1", At: time.Now().UTC(), Before: s.Before, After: s.After, Scope: s.Scope, Summary: s.Counts, Status: s.status()}
		var out strings.Builder
		fmt.Fprint(&out, "# 基线巡检交接\n\n")
		fmt.Fprintf(&out, "前次报告摘要 `%s`  \n本班报告摘要 `%s`\n\n", s.Before.Digest, s.After.Digest)
		fmt.Fprintln(&out, "~~~text")
		s.summaryText(&out)
		fmt.Fprintln(&out, "~~~\n\n## 优先跟进")
		n := 0
		for i := range s.all {
			r := &s.all[i]
			if !r.Conflict && (r.Verification == "config_resolved" || r.Transition == "waived" && !r.PriorOpen) {
				continue
			}
			fmt.Fprintf(&out, "\n- %s\n", r.brief())
			n++
			if n == 10 {
				break
			}
		}
		if n == 0 {
			fmt.Fprintln(&out, "\n无优先跟进记录。")
		}
		fmt.Fprintln(&out, "\n明细覆盖指定的设备和规则范围，不受分页、状态和严重度过滤影响。按完整问题 ID 和证据引用复核，文件不能作为销项依据。")
		summary := []byte(out.String())
		if _, err := disk.WriteFile(ctx, filepath.Join(tmp, "summary.md"), summary); err != nil {
			return err
		}
		index.Files = append(index.Files, shiftFile{"summary.md", string(evidence.DigestOf(summary)), n})
		for _, name := range []string{"findings.jsonl", "gaps.jsonl", "verifications.jsonl"} {
			part, err := s.writeLines(ctx, tmp, name)
			if err != nil {
				return err
			}
			index.Files = append(index.Files, part)
		}
		raw, err := json.Marshal(index)
		if err != nil {
			return err
		}
		if _, err = disk.WriteFile(ctx, filepath.Join(tmp, "manifest.json"), raw); err != nil {
			return err
		}
		s.Manifest = string(evidence.DigestOf(raw))
		return disk.SyncDir(tmp)
	})
}

func (s *shiftResult) writeLines(ctx context.Context, dir, name string) (part shiftFile, err error) {
	part.File = name
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return part, err
	}
	defer func() {
		if e := f.Close(); err == nil {
			err = e
		}
	}()
	h := sha256.New()
	buf := bufio.NewWriterSize(io.MultiWriter(f, h), 64<<10)
	enc := json.NewEncoder(buf)
	for i := range s.all {
		if err := ctx.Err(); err != nil {
			return part, err
		}
		r := &s.all[i]
		if name == "findings.jsonl" && r.Kind != "finding" || name == "gaps.jsonl" && r.Kind == "finding" || name == "verifications.jsonl" && !r.PriorOpen {
			continue
		}
		if err := enc.Encode(r); err != nil {
			return part, err
		}
		part.Count++
	}
	if err := buf.Flush(); err != nil {
		return part, err
	}
	part.SHA = hex.EncodeToString(h.Sum(nil))
	return part, f.Sync()
}
