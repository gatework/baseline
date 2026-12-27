package cli

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/disk"
	"github.com/gatework/netops/v2/term"
)

const receiptSchema = "baseline.recheck.bundle.v1"

type receiptPart struct {
	bundlePart
	Count int `json:"count"`
}

type receiptManifest struct {
	Schema  string         `json:"schema"`
	Summary receiptSummary `json:"summary"`
	Parts   []receiptPart  `json:"parts"`
}

type receiptPublication struct {
	Schema    string          `json:"schema"`
	Directory string          `json:"directory"`
	Manifest  evidence.Digest `json:"manifest_sha256"`
	Parts     int             `json:"parts"`
	Summary   receiptSummary  `json:"summary"`
}

func receiptPartName(n int) string { return fmt.Sprintf("receipts-%05d.jsonl", n) }

func (s *receiptSink) publish(ctx context.Context, dir string) (receiptPublication, error) {
	dir = filepath.Clean(dir)
	out := receiptPublication{Schema: receiptSchema, Directory: dir, Summary: s.summary}
	err := publishDirectory(ctx, dir, func(tmp string) error {
		index := receiptManifest{Schema: receiptSchema, Summary: s.summary, Parts: []receiptPart{}}
		if err := s.writeParts(ctx, tmp, &index); err != nil {
			return err
		}
		raw, err := json.Marshal(index)
		if err != nil {
			return err
		}
		if len(raw) > indexLimit {
			return term.ErrResultLimit
		}
		if _, err = disk.WriteFile(ctx, filepath.Join(tmp, "manifest.json"), raw); err != nil {
			return err
		}
		out.Manifest = evidence.DigestOf(raw)
		out.Parts = len(index.Parts)
		return nil
	})
	return out, err
}

// Each line is one complete receipt. Page boundaries never split a receipt.
func (s *receiptSink) writeParts(ctx context.Context, tmp string, index *receiptManifest) error {
	var buf bytes.Buffer
	count := 0
	flush := func() error {
		if count == 0 {
			return nil
		}
		if _, err := disk.WriteFile(ctx, filepath.Join(tmp, receiptPartName(len(index.Parts))), buf.Bytes()); err != nil {
			return err
		}
		index.Parts = append(index.Parts, receiptPart{bundlePart: bundlePart{buf.Len(), evidence.DigestOf(buf.Bytes())}, Count: count})
		count = 0
		buf.Reset()
		return nil
	}
	if err := s.each(ctx, func(line []byte) error {
		if len(line) >= partLimit {
			return term.ErrResultLimit
		}
		if buf.Len()+len(line)+1 > partLimit {
			if err := flush(); err != nil {
				return err
			}
		}
		count++
		buf.Write(line)
		buf.WriteByte('\n')
		return nil
	}); err != nil {
		return err
	}
	return flush()
}

type receiptOptions struct {
	bundle, read, revision string
	offset, limit          int
}

func (o *receiptOptions) bind(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringVar(&o.bundle, "bundle", "", "将复验结果按行分片写入新目录，返回清单摘要")
	f.StringVar(&o.read, "receipts", "", "分页读取已有复验回执目录，不重新执行复验")
	f.StringVar(&o.revision, "revision", "", "复验清单 SHA256，续页必需")
	f.IntVar(&o.offset, "offset", 0, "从第几条复验回执开始（从 0 计）")
	f.IntVar(&o.limit, "limit", 100, "每页复验回执上限（1–1000）")
}

func (o *receiptOptions) validate(cmd *cobra.Command, structured bool) error {
	f := cmd.Flags()
	if f.Changed("bundle") && (!structured || strings.TrimSpace(o.bundle) == "") {
		return usageError("--bundle 需要新目录和 --json")
	}
	if !f.Changed("receipts") {
		if f.Changed("offset") || f.Changed("revision") || f.Changed("limit") {
			return usageError("分页参数仅用于 --receipts")
		}
		return nil
	}
	if !structured || strings.TrimSpace(o.read) == "" || o.offset < 0 || o.limit < 1 || o.limit > 1000 {
		return usageError("--receipts 需要目录、--json 和有效分页参数")
	}
	if (o.offset > 0 || f.Changed("revision")) && !evidence.Digest(o.revision).Valid() {
		return usageError("续页需要完整的 --revision")
	}
	for name := range strings.FieldsSeq("bundle report check select exclude collect live inventory env-file collection-dir snapshot") {
		if f.Changed(name) {
			return usageError("--receipts 与 --%s 不能同时使用", name)
		}
	}
	return nil
}

type receiptPage struct {
	Revision evidence.Digest   `json:"revision"`
	Summary  receiptSummary    `json:"summary"`
	Offset   int               `json:"offset"`
	Next     int               `json:"next_offset,omitempty"`
	Rows     []json.RawMessage `json:"rows"`
}

func (o *receiptOptions) page(cmd *cobra.Command) error {
	root, err := os.OpenRoot(o.read)
	if err != nil {
		return runError(err)
	}
	defer root.Close()
	reader := bundleReader{root: root, check: cmd.Context().Err}
	raw, err := reader.readFile("manifest.json", indexLimit)
	var index receiptManifest
	if err != nil || len(raw) > indexLimit || jsonv2.Unmarshal(raw, &index, jsonv2.RejectUnknownMembers(true)) != nil || !index.valid() {
		return rejectedReport("invalid_bundle", errReport)
	}
	rev := evidence.DigestOf(raw)
	if o.revision != "" && o.revision != string(rev) {
		return term.WithIssue(usageError("回执清单已变化"), term.Issue{Code: "revision_changed", Field: "revision"})
	}
	if o.offset > index.Summary.Total {
		return usageError("复验回执偏移超出范围")
	}
	page := receiptPage{Revision: rev, Summary: index.Summary, Offset: o.offset, Rows: []json.RawMessage{}}
	if err := page.load(&reader, index.Parts, o.limit); err != nil {
		return err
	}
	if next := o.offset + len(page.Rows); next < index.Summary.Total {
		page.Next = next
	}
	if err := writeResult(cmd, page); err != nil {
		return err
	}
	return page.Summary.outcome()
}

func (m receiptManifest) valid() bool {
	s := m.Summary
	if m.Schema != receiptSchema || s.Total < 0 || s.StillOpen < 0 || s.Resolved < 0 || s.Undetermined < 0 {
		return false
	}
	total := 0
	for _, p := range m.Parts {
		if !p.Digest.Valid() || p.Count < 1 || p.Count > p.Bytes || p.Bytes > partLimit {
			return false
		}
		total += p.Count
	}
	return total == s.Total && s.StillOpen <= total && s.Resolved <= total && s.Undetermined == total-s.StillOpen-s.Resolved
}

// Only read the parts that intersect this page. The pinned manifest binds
// the original disposition independently of which rows the client requests.
func (p *receiptPage) load(reader *bundleReader, parts []receiptPart, limit int) error {
	skip, budget := p.Offset, partLimit
	for i, part := range parts {
		if err := reader.check(); err != nil {
			return err
		}
		if skip >= part.Count {
			skip -= part.Count
			continue
		}
		raw, err := reader.readFile(receiptPartName(i), part.Bytes)
		if err != nil || len(raw) != part.Bytes || evidence.DigestOf(raw) != part.Digest ||
			raw[len(raw)-1] != '\n' || bytes.Count(raw, []byte{'\n'}) != part.Count {
			return rejectedReport("invalid_report_part", errReport)
		}
		for line := range bytes.SplitSeq(raw[:len(raw)-1], []byte{'\n'}) {
			if skip > 0 {
				skip--
				continue
			}
			if len(line) > budget {
				return nil
			}
			if len(line) == 0 || line[0] != '{' || !json.Valid(line) {
				return rejectedReport("invalid_report_part", errReport)
			}
			p.Rows = append(p.Rows, bytes.Clone(line))
			budget -= len(line)
			if len(p.Rows) == limit {
				return nil
			}
		}
	}
	return nil
}
