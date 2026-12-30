package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/spf13/cobra"

	"github.com/gatework/baseline/remediate"
	"github.com/gatework/netops/v2/term"
)

// Keep a small response in memory. Larger runs spool private, device-sized
// blocks out of order, then read them in original report order after the
// generation check. Only a fully successful read may publish a receipt.
type receiptSink struct {
	scratchDir func() (string, error)
	mu         sync.Mutex
	index      []receiptBlock
	memory     bytes.Buffer
	file       *os.File
	size       int64
	summary    receiptSummary
}

type receiptBlock struct {
	position int64
	length   int
	done     bool
}

type receiptSummary struct {
	Total        int  `json:"total"`
	StillOpen    int  `json:"still_open"`
	Resolved     int  `json:"config_resolved"`
	Undetermined int  `json:"undetermined"`
	Partial      bool `json:"source_partial"`
}

func (s receiptSummary) outcome() error {
	switch {
	case s.Partial || s.Undetermined > 0:
		return errIncomplete
	case s.StillOpen > 0:
		return errFindings
	default:
		return nil
	}
}

func newReceiptSink(n int, scratchDir func() (string, error)) *receiptSink {
	return &receiptSink{index: make([]receiptBlock, n), scratchDir: scratchDir}
}

func (s *receiptSink) close() {
	if s.file != nil {
		_ = s.file.Close()
		_ = os.Remove(s.file.Name())
		s.file = nil
	}
}

// written is called only after the worker pool has joined.
func (s *receiptSink) written(i int) bool { return s.index[i].done }

func (s *receiptSink) put(ctx context.Context, i int, rows []remediate.RecheckReceipt) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	var open, resolved int
	for j := range rows {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := enc.Encode(&rows[j]); err != nil {
			return err
		}
		switch rows[j].State {
		case "still_open":
			open++
		case "config_resolved":
			resolved++
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.index[i].done {
		return errors.New("重复的复验设备")
	}
	n := buf.Len()
	if err := s.append(buf.Bytes()); err != nil {
		return runError(err)
	}
	s.index[i] = receiptBlock{position: s.size, length: n, done: true}
	s.size += int64(n)
	s.summary.Total += len(rows)
	s.summary.StillOpen += open
	s.summary.Resolved += resolved
	s.summary.Undetermined += len(rows) - open - resolved
	return nil
}

func (s *receiptSink) append(data []byte) error {
	if s.file == nil && s.memory.Len()+len(data) <= 1<<20 {
		_, err := s.memory.Write(data)
		return err
	}
	if s.file == nil {
		dir, err := s.scratchDir()
		if err != nil {
			return err
		}
		f, err := os.CreateTemp(dir, ".baseline-recheck-*")
		if err != nil {
			return err
		}
		s.file = f
		if _, err = s.memory.WriteTo(f); err != nil {
			return err
		}
		s.memory = bytes.Buffer{}
	}
	_, err := s.file.Write(data)
	return err
}

// each passes one encoded receipt without its terminating newline.
func (s *receiptSink) each(ctx context.Context, visit func([]byte) error) error {
	var source io.ReaderAt = bytes.NewReader(s.memory.Bytes())
	if s.file != nil {
		source = s.file
	}
	var buf []byte
	for _, entry := range s.index {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !entry.done {
			return io.ErrUnexpectedEOF
		}
		if entry.length == 0 {
			continue
		}
		if cap(buf) < entry.length {
			buf = make([]byte, entry.length)
		}
		data := buf[:entry.length]
		if _, err := source.ReadAt(data, entry.position); err != nil {
			return err
		}
		for line := range bytes.SplitSeq(data[:len(data)-1], []byte{'\n'}) {
			if err := visit(line); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func (s *receiptSink) array(ctx context.Context) (json.RawMessage, error) {
	var buf bytes.Buffer
	buf.Grow(int(s.size) + 2)
	buf.WriteByte('[')
	err := s.each(ctx, func(line []byte) error {
		if buf.Len() > 1 {
			buf.WriteByte(',')
		}
		buf.Write(line)
		return nil
	})
	buf.WriteByte(']')
	return buf.Bytes(), err
}

// The operation envelope is bounded at 32 MiB. Reserve space for status,
// issues and correlation metadata instead of discovering overflow on stdout.
const inlineReceipts = (32 << 20) - (64 << 10)

func (a *app) deliverReceipts(cmd *cobra.Command, s *receiptSink, dir string) error {
	ctx := cmd.Context()
	if !a.json {
		if _, err := fmt.Fprintln(cmd.OutOrStdout(), "配置复验（业务恢复另验）\n设备  规则  对象  结论  原因  原有/未结/豁免"); err != nil {
			return runError(err)
		}
		err := s.each(ctx, func(line []byte) error {
			var row remediate.RecheckReceipt
			if err := json.Unmarshal(line, &row); err != nil {
				return err
			}
			return printRecheck(cmd.OutOrStdout(), []remediate.RecheckReceipt{row})
		})
		if err != nil {
			return runError(err)
		}
		return s.summary.outcome()
	}
	var result any
	if dir != "" || s.size > inlineReceipts {
		if a.env.linked || a.env.OperatorEnvironment != "" {
			return term.WithIssue(runError(term.ErrResultLimit), term.Issue{Code: "limit_exceeded", Reason: "narrow_check_or_use_local_bundle"})
		}
		if dir == "" {
			cfg, err := a.settings(ctx)
			if err != nil {
				return err
			}
			name, _, _, err := a.runtimeEnv().SuiteProfile(ctx, a.read.Environment, cfg.Environment)
			if err != nil {
				return err
			}
			home := a.runtimeEnv().EnvironmentDir(name)
			if home == "" {
				return runError(errors.New("无法定位复验回执目录"))
			}
			dir = filepath.Join(home, "artifacts", "recheck-"+rand.Text())
		}
		receipt, err := s.publish(ctx, dir)
		if err != nil {
			return runError(err)
		}
		result = receipt
	} else {
		raw, err := s.array(ctx)
		if err != nil {
			return runError(err)
		}
		result = raw
	}
	if err := writeResult(cmd, result); err != nil {
		return err
	}
	return s.summary.outcome()
}
