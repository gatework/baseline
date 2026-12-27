package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/disk"
)

// ProbeRequest specifies the resource, plan, phase and observed digests that
// an independent operator-controlled monitor must attest to.
type ProbeRequest struct {
	Run           string          `json:"execution_id"`
	Origin        string          `json:"source_execution_id,omitempty"`
	StageName     string          `json:"stage_name,omitempty"`
	Plan          string          `json:"plan"`
	Device        device.Device   `json:"device"`
	Phase         string          `json:"phase"`
	Action        int             `json:"action"`
	Stage         int             `json:"stage"`
	Subject       string          `json:"subject,omitempty"`
	Port          string          `json:"port,omitempty"`
	Verify        string          `json:"verify,omitempty"`
	Targets       []string        `json:"targets,omitempty"`
	ConfigTargets []string        `json:"config_targets,omitempty"`
	Before        evidence.Digest `json:"before,omitempty"`
	Observed      evidence.Digest `json:"observed,omitempty"`
}

// ErrNotPersisted is positive evidence that a known running configuration is
// missing from startup. No other negative or unavailable answer authorizes save.
var ErrNotPersisted = errors.New("deploy: confirmed not persisted")

// ProbeFunc returns nil only for an affirmative, fresh result. Only a
// persisted probe may return ErrNotPersisted to attest a known mismatch.
type ProbeFunc func(context.Context, ProbeRequest) error

// ProbeCommand invokes the configured executable directly, with the complete
// request on stdin. It runs without inherited credentials or shell expansion.
func ProbeCommand(path string) ProbeFunc {
	return func(ctx context.Context, r ProbeRequest) error {
		if !filepath.IsAbs(path) {
			return errors.New("deploy: absolute verification provider path required")
		}
		if err := disk.CheckPrivate(filepath.Dir(path)); err != nil {
			return errors.New("deploy: verification provider directory is not private")
		}
		st, err := os.Lstat(path)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o022 != 0 || st.Mode().Perm()&0o100 == 0 {
			return errors.New("deploy: unsafe verification provider")
		}
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		payload, err := json.Marshal(r)
		if err != nil {
			return err
		}
		// #nosec G204 -- absolute operator-selected executable; plan data travels only via stdin.
		cmd := exec.CommandContext(ctx, path)
		cmd.Dir = filepath.Dir(path)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
		cmd.Stdin = bytes.NewReader(payload)
		cmd.WaitDelay = time.Second
		var dst boundedOutput
		cmd.Stdout = &dst
		if err := cmd.Run(); err != nil || ctx.Err() != nil {
			return errors.New("deploy: verification provider failed")
		}
		return probeResponse(r.Phase, dst.data.Bytes())
	}
}

// The protocol has only three legal wire encodings after whitespace removal.
// A struct decoder would silently accept duplicate and case-insensitive keys.
func probeResponse(phase string, data []byte) error {
	var compact bytes.Buffer
	if len(data) <= maxProbeResponse && json.Compact(&compact, data) == nil {
		switch compact.String() {
		case `{"ok":true}`:
			return nil
		case `{"ok":false,"persisted":false}`, `{"persisted":false,"ok":false}`:
			if phase == "persisted" {
				return ErrNotPersisted
			}
		}
	}
	return errors.New("deploy: ambiguous or unavailable verification evidence")
}

const maxProbeResponse = 4096

type boundedOutput struct{ data bytes.Buffer }

func (w *boundedOutput) Write(p []byte) (int, error) {
	if len(p) > maxProbeResponse-w.data.Len() {
		return 0, errors.New("deploy: oversized verification response")
	}
	return w.data.Write(p)
}

// ResolveFunc provides immutable, explicitly versioned credential references.
type ResolveFunc func(ctx context.Context, nameVersion string) (string, error)

var reference = regexp.MustCompile(`\{\{secret:([A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+)\}\}`)
var secretToken = regexp.MustCompile(`^[A-Za-z0-9_@.+/=-]{1,255}$`)

func resolveCommands(ctx context.Context, resolve ResolveFunc, lines []change.Command) ([]change.Command, error) {
	out := make([]change.Command, 0, len(lines))
	for _, c := range lines {
		if !c.Sensitive {
			if strings.Contains(c.Text, "{{") || strings.Contains(c.Text, "}}") {
				return nil, errors.New("deploy: secret reference in public command")
			}
			out = append(out, c)
			continue
		}
		slots := reference.FindAllStringSubmatchIndex(c.Text, -1)
		if len(slots) == 0 || resolve == nil {
			return nil, errors.New("deploy: sensitive command requires a versioned reference")
		}
		var b strings.Builder
		start := 0
		for _, slot := range slots {
			// Device quoting varies; substitute an entire, validated CLI token.
			if (slot[0] > 0 && c.Text[slot[0]-1] != ' ') || (slot[1] < len(c.Text) && c.Text[slot[1]] != ' ') {
				return nil, errors.New("deploy: credential is not an isolated token")
			}
			value, err := resolve(ctx, c.Text[slot[2]:slot[3]])
			if err != nil || !secretToken.MatchString(value) {
				return nil, errors.New("deploy: invalid credential or reference")
			}
			b.WriteString(c.Text[start:slot[0]])
			b.WriteString(value)
			start = slot[1]
		}
		b.WriteString(c.Text[start:])
		if strings.ContainsAny(b.String(), "{}") {
			return nil, fmt.Errorf("deploy: malformed credential reference")
		}
		out = append(out, change.Command{Text: b.String(), Sensitive: true})
	}
	return out, nil
}
