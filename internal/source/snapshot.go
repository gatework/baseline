package source

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/snapshot"
)

const (
	showRunning    = "show running-config"
	displayCurrent = "display current-configuration"
	nxBanner       = "!Command: " + showRunning
	nxPlatform     = "cisco_nxos"
	iosPlatform    = "cisco_ios"
)

// NewPinnedSet uses the immutable import membership, including devices with no files.
func NewPinnedSet(set *snapshot.Set, clean CleanConfig) *Dir {
	root := set.RuntimeDir()
	if set.Manifest.Kind == "configuration" {
		root = set.ConfigDir()
	}
	return &Dir{pinned: set, root: root, clean: clean}
}

// PinnedTarget resolves one member of a previously bound manifest. It retains
// the original identity, read-time integrity checks and missing-member status.
func (d *Dir) PinnedTarget(ctx context.Context, addr netip.Addr) (workflow.Target, error) {
	if d.pinned == nil || !addr.IsValid() {
		return workflow.Target{}, workflow.ErrNoTargets
	}
	addr = addr.Unmap()
	for i := range d.pinned.Manifest.Members {
		if err := ctx.Err(); err != nil {
			return workflow.Target{}, err
		}
		m := &d.pinned.Manifest.Members[i]
		if m.Device.Mgmt.Unmap() == addr {
			return d.pinnedTarget(*m), nil
		}
	}
	return workflow.Target{}, workflow.ErrNoTargets
}

func (d *Dir) pinnedTarget(m snapshot.Member) workflow.Target {
	t := workflow.Target{Device: m.Device, Source: report.Source{
		Environment: d.pinned.Manifest.Environment, Snapshot: evidence.Digest(d.pinned.ID),
		Reason: m.Reason, Identity: m.Identity,
	}}
	switch m.Status {
	case "available", "partial":
		t.Source.Status = backup.StatusAvailable
		t.Read = func(ctx context.Context) (string, report.Source, error) {
			if d.pinned.Manifest.Kind == "configuration" {
				body, member, err := d.pinned.ReadConfig(ctx, m.Device.Mgmt)
				src := t.Source
				src.File = backup.Target(m.Device).File
				if err != nil {
					src.Status, src.Reason = backup.StatusInvalid, "integrity_mismatch"
					if errors.Is(err, fs.ErrNotExist) {
						src.Status, src.Reason = backup.StatusMissing, "file_missing"
					}
					return "", src, err
				}
				src.TimeBasis = report.ParseTimeBasis(member.TimeBasis)
				src.Origin = report.SnapshotOrigin(member.Source)
				src.Cached = src.Origin != cache.SourceStored
				src.CapturedAt, src.Digest, src.Bytes = member.ObservedAt, member.Digest, int64(len(body))
				return body, src, nil
			}
			return d.readRuntimeMember(ctx, m)
		}
		t.ReadArchived = t.Read
	case "missing":
		t.Source.Status = backup.StatusMissing
	case "identity_conflict", "conflict":
		t.Source.Status = backup.StatusConflict
	default:
		t.Source.Status = backup.StatusInvalid
	}
	return t
}

func (d *Dir) readRuntimeMember(ctx context.Context, m snapshot.Member) (string, report.Source, error) {
	src := report.Source{
		Environment: d.pinned.Manifest.Environment, Snapshot: evidence.Digest(d.pinned.ID),
		Status: backup.StatusInvalid, Reason: "integrity_mismatch",
	}
	host := m.Device.Mgmt.String()
	// Shared replay verifies all sidecar receipts against the manifest and opens only configuration bodies.
	var position, number int
	c, err := d.pinned.ReadCommands(ctx, m.Device.Mgmt, func(command string) bool {
		number++
		if configCommand(command) {
			position = number
			return true
		}
		return false
	})
	if err != nil {
		return "", src, err
	}
	if len(c.Outputs) > 1 {
		src.Status, src.Reason = backup.StatusConflict, "multiple_configurations"
		return "", src, backup.ErrIntegrity
	}
	var config *capture.Output
	if len(c.Outputs) == 1 {
		config = &c.Outputs[0]
	}
	if config == nil {
		src.Status, src.Reason = backup.StatusMissing, "configuration_missing"
		return "", src, ErrNoConfigs
	}
	src.Identity = config.Identity
	if config.Identity == cache.IdentityMismatch {
		src.Status, src.Reason = backup.StatusConflict, "identity_mismatch"
		return "", src, backup.ErrIntegrity
	}
	src.Reason = "unverified_configuration"
	if !config.OK() || config.RecordedPrompts == nil {
		return "", src, backup.ErrIntegrity
	}
	platform := m.Device.Platform
	if config.Command == showRunning {
		platform = ciscoHeader(strings.NewReader(config.Normalized()), *config.RecordedPrompts)
	}
	text, err := d.fullConfig(ctx, *config, platform)
	if err != nil {
		return "", src, err
	}
	src.File = filepath.Join(host, filepath.Base(snapshot.BodyPath(filepath.Join(d.pinned.RuntimeDir(), host, fmt.Sprintf("%02d-%s.json", position, strings.ReplaceAll(config.Command, " ", "-"))))))
	src.Status, src.Reason = backup.StatusAvailable, ""
	src.Origin = cache.SourceStored
	src.TimeBasis = report.TimeObservation
	src.CapturedAt, src.Bytes, src.Digest = config.RecordedAt, int64(len(text)), evidence.DigestString(text)
	return text, src, nil
}

func configCommand(command string) bool {
	return command == showRunning || command == displayCurrent
}

func (d *Dir) snapshotTargets(ctx context.Context, root string) ([]workflow.Target, error) {
	// An explicit empty backup selection remains authoritative.
	for _, name := range []string{"plan.json", "report.json", "summary.json"} {
		if _, err := os.Lstat(filepath.Join(root, name)); err == nil {
			return []workflow.Target{}, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	dirs, err := snapshot.List(root)
	if err != nil {
		return nil, err
	}
	out := make([]workflow.Target, 0, len(dirs))
	for _, dir := range dirs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		t := d.snapshotTarget(ctx, dir)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

// Sidecars supply the hostname. Cisco's shared command also needs its response
// header to select the extractor after cleaning removes the NX-OS banner.
func (d *Dir) snapshotTarget(ctx context.Context, dir string) workflow.Target {
	// snapshot.List emits only canonical address directories.
	host := netip.MustParseAddr(filepath.Base(dir))
	t := workflow.Target{
		Device: device.Device{Mgmt: host}.Normalize(),
		Source: report.Source{Status: backup.StatusMissing, Reason: "configuration_missing"},
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Source.Status, t.Source.Reason = backup.StatusInvalid, workflow.CodeRead
		return t
	}
	var selected snapshot.Sidecar
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		sc, err := snapshot.ReadSidecar(ctx, filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Source.Status, t.Source.Reason = backup.StatusInvalid, "invalid_sidecar"
			return t
		}
		name := cmp.Or(capture.PromptHostname(sc.PromptAfter), capture.PromptHostname(sc.PromptBefore))
		if t.Device.Name == "" {
			t.Device.Name = name
		}
		if !configCommand(sc.Command) {
			continue
		}
		if selected.Command != "" {
			t.Source.Status, t.Source.Reason = backup.StatusConflict, "multiple_configurations"
			return t
		}
		selected = sc
		t.Device.Name = cmp.Or(name, t.Device.Name)
		t.Source = report.Source{
			File:       filepath.Join(filepath.Base(dir), filepath.Base(snapshot.BodyPath(filepath.Join(dir, entry.Name())))),
			CapturedAt: sc.RecordedAt, TimeBasis: report.TimeObservation, Status: backup.StatusAvailable,
		}
	}
	if selected.Command == "" {
		return t
	}
	if selected.Identity == cache.IdentityMismatch {
		t.Source.Identity, t.Source.Status, t.Source.Reason = cache.IdentityMismatch, backup.StatusConflict, "identity_mismatch"
		return t
	}
	// An external transcript cannot attest to a local session.
	if selected.Identity != "" {
		t.Source.Identity = cache.IdentityUnavailable
	}
	if !selected.Success || selected.Error != "" || selected.Bytes <= 0 || selected.SHA256 == "" {
		t.Source.Status, t.Source.Reason = backup.StatusInvalid, "unverified_configuration"
		return t
	}
	if selected.Command == showRunning {
		path := filepath.Join(dir, filepath.Base(t.Source.File))
		t.Device.Platform = ciscoSnapshotPlatform(path, selected)
	}
	src := t.Source
	platform := t.Device.Platform
	t.Read = func(ctx context.Context) (string, report.Source, error) {
		return d.readSnapshot(ctx, dir, selected, src, platform)
	}
	t.ReadArchived = t.Read
	return t
}

func (d *Dir) readSnapshot(ctx context.Context, dir string, selected snapshot.Sidecar, src report.Source, platform string) (string, report.Source, error) {
	c, err := snapshot.ReadDirSome(ctx, dir, configCommand)
	if err != nil {
		switch {
		case ctx.Err() != nil:
			return "", src, ctx.Err()
		case errors.Is(err, fs.ErrNotExist):
			src.Status, src.Reason = backup.StatusMissing, "file_missing"
		default:
			src.Status, src.Reason = backup.StatusInvalid, "integrity_mismatch"
		}
		return "", src, err
	}
	o, ok := c.Answer(selected.Command)
	if len(c.Outputs) != 1 || !ok || !sameReceipt(o, selected) {
		src.Status, src.Reason = backup.StatusInvalid, "integrity_mismatch"
		return "", src, backup.ErrIntegrity
	}
	text, err := d.fullConfig(ctx, o, platform)
	if err != nil {
		if ctx.Err() != nil {
			return "", src, ctx.Err()
		}
		src.Status, src.Reason = backup.StatusInvalid, "unverified_configuration"
		return "", src, err
	}
	src.Origin = cache.SourceStored
	src.Bytes, src.Digest = int64(len(text)), evidence.DigestString(text)
	return text, src, nil
}

// The hint is provisional until Read verifies the receipt, the same header and
// the complete vendor response. An unavailable file still has its own target.
func ciscoSnapshotPlatform(path string, sc snapshot.Sidecar) string {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() != int64(sc.Bytes) || sc.Bytes > snapshot.MaxOutput {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	return ciscoHeader(io.LimitReader(f, int64(sc.Bytes)), capture.Prompts{Before: sc.PromptBefore, After: sc.PromptAfter})
}

// Only a banner in the command preamble identifies NX-OS. The same words
// inside an IOS banner or other configuration text do not identify the OS.
func ciscoHeader(r io.Reader, prompts capture.Prompts) string {
	scan := bufio.NewScanner(r)
	scan.Buffer(nil, snapshot.MaxOutput+1)
	for scan.Scan() {
		line := strings.TrimSpace(strings.ReplaceAll(scan.Text(), "\x00", ""))
		switch {
		case line == nxBanner:
			return nxPlatform
		case strings.HasPrefix(line, "!Command:"):
			return ""
		case line == "", strings.HasPrefix(line, "!"), withoutRecordedPrompt(line, prompts) == showRunning,
			strings.HasPrefix(line, "Building configuration"), strings.HasPrefix(line, "Current configuration"):
			continue
		default:
			return iosPlatform
		}
	}
	return ""
}

// Bind the lazy read to the receipt used for hostname selection, even if
// another process replaces the device directory between Scan and Read.
func sameReceipt(o capture.Output, sc snapshot.Sidecar) bool {
	before, after := capture.PromptHostname(sc.PromptBefore), capture.PromptHostname(sc.PromptAfter)
	return (before == "" || after == "" || strings.EqualFold(before, after)) && o.RecordedPrompts != nil &&
		o.RecordedPrompts.Before == sc.PromptBefore && o.RecordedPrompts.After == sc.PromptAfter &&
		o.CollectionID == sc.CollectionID && o.Identity == sc.Identity &&
		o.RecordedAt.Equal(sc.RecordedAt) && len(o.Raw) == sc.Bytes && o.Digest() == evidence.Digest(sc.SHA256)
}

// Verify evidence specific to an offline transcript before handing its body
// to the same vendor cleaner used by a live read. NX-OS has no terminator,
// so require the banner for the full command and the observed closing prompt.
func (d *Dir) fullConfig(ctx context.Context, o capture.Output, platform string) (string, error) {
	if d.clean == nil {
		return "", errors.New("source: missing snapshot configuration verifier")
	}
	raw := o.Normalized()
	content, err := parse.New(ctx, raw, parse.Limits{})
	if err != nil {
		return "", err
	}
	lines := content.Lines()
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1].Text) == "" {
		lines = lines[:len(lines)-1]
	}
	closed := len(lines) > 0 && o.Prompt != "" && strings.TrimSpace(lines[len(lines)-1].Text) == o.Prompt
	if closed {
		lines = lines[:len(lines)-1]
	}
	name := cmp.Or(capture.PromptHostname(o.Prompt), capture.PromptHostname(o.RecordedPrompts.Before))
	lines, err = stripCommandEcho(lines, o)
	if err != nil {
		return "", err
	}
	if o.Command == showRunning {
		if platform == "" || platform != ciscoHeader(strings.NewReader(raw), *o.RecordedPrompts) || platform == nxPlatform && (name == "" || !closed) {
			return "", backup.ErrIntegrity
		}
	} else {
		platform = "h3c"
	}
	if err := verifyConfigIdentity(lines, o, name); err != nil {
		return "", err
	}
	body := make([]string, 0, len(lines))
	for _, line := range lines {
		body = append(body, line.Text)
	}
	return d.clean(platform, o.Command, body)
}

// A backup can itself contain a complete terminal transcript. Check its
// command and hostname without stripping framing from the actual payload.
func verifyConfigIdentity(lines []parse.Line, o capture.Output, name string) error {
	proof, err := stripCommandEcho(lines, o)
	if err != nil {
		return err
	}
	var version, matchedName bool
	for _, line := range proof {
		s := strings.TrimSpace(line.Text)
		switch {
		case strings.HasPrefix(s, "!Command:") && (o.Command != showRunning || s != nxBanner),
			strings.HasPrefix(s, showRunning), strings.HasPrefix(s, displayCurrent):
			return backup.ErrIntegrity
		case strings.HasPrefix(s, "version "):
			version = true
		default:
			fields := strings.Fields(s)
			if len(fields) == 2 && (o.Command == displayCurrent && fields[0] == "sysname" || o.Command == showRunning && (fields[0] == "hostname" || fields[0] == "switchname")) {
				if name != "" && !strings.EqualFold(fields[1], name) {
					return backup.ErrIntegrity
				}
				matchedName = true
			}
		}
	}
	if !version || !matchedName {
		return backup.ErrIntegrity
	}
	return nil
}

// Older exporters include leading blank lines or prefix the echo with the prompt.
func stripCommandEcho(lines []parse.Line, o capture.Output) ([]parse.Line, error) {
	for i, line := range lines {
		s := strings.TrimSpace(line.Text)
		if s == "" {
			continue
		}
		echo := withoutRecordedPrompt(s, *o.RecordedPrompts)
		switch {
		case echo == o.Command:
			return lines[i+1:], nil
		case strings.HasPrefix(echo, "show "), strings.HasPrefix(echo, "display "):
			return nil, backup.ErrIntegrity
		}
		break
	}
	return lines, nil
}

func withoutRecordedPrompt(line string, prompts capture.Prompts) string {
	for _, p := range []string{prompts.Before, prompts.After} {
		p = strings.TrimSpace(strings.ReplaceAll(p, "\x00", ""))
		if rest, ok := strings.CutPrefix(line, p); p != "" && ok {
			return strings.TrimSpace(rest)
		}
	}
	return line
}
