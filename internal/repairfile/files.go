// Package repairfile stores reviewed plans and exports native configuration stages.
package repairfile

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/disk"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/remediate"
)

const (
	maxPlan    = 128 << 20
	maxTargets = 8 << 20
)

// Load reads a reviewed plan and checks its schema, digest and deployment schedule.
func Load(ctx context.Context, dir string) (remediate.Plan, error) {
	var p remediate.Plan
	s, err := store.OpenExisting(dir)
	if err != nil {
		return p, err
	}
	b, err := s.Read(ctx, "plan.json", maxPlan)
	if err != nil {
		return p, err
	}
	if err := jsonv2.Unmarshal(b, &p, jsonv2.RejectUnknownMembers(true)); err != nil {
		return p, fmt.Errorf("repairfile: decode plan: %w", err)
	}
	return p, p.Validate()
}

// Write saves the manifest and registers its digest in the operator's private state.
func Write(ctx context.Context, dir, state string, plan remediate.Plan) error {
	if err := plan.Validate(); err != nil {
		return err
	}
	if dir != "" {
		if err := publish(dir, func(tmp *store.Store) error {
			_, err := tmp.WriteJSONLimit(ctx, "plan.json", plan, maxPlan)
			return err
		}); err != nil {
			return err
		}
	}
	trusted, err := store.Open(state)
	if err != nil {
		return err
	}
	if _, err := trusted.WriteJSONLimit(ctx, "plans/"+plan.Digest+"/plan.json", plan, maxPlan); err != nil {
		return err
	}
	_, err = trusted.Write(ctx, issued(plan.Digest), []byte(plan.Digest))
	return err
}

// ByDigest opens the operator's private copy of the reviewed manifest.
func ByDigest(ctx context.Context, state, digest string) (remediate.Plan, error) {
	if !evidence.Digest(digest).Valid() {
		return remediate.Plan{}, errors.New("repairfile: invalid plan digest")
	}
	p, err := Load(ctx, filepath.Join(state, "plans", digest))
	if err == nil && p.Digest != digest {
		return remediate.Plan{}, errors.New("repairfile: plan binding mismatch")
	}
	return p, err
}

func issued(digest string) string { return "issued/" + store.Name(digest) }

// Issued verifies that the plan was produced locally for the executing operator.
func Issued(ctx context.Context, state, digest string) error {
	s, err := store.OpenExisting(state)
	if err != nil {
		return err
	}
	b, err := s.Read(ctx, issued(digest), 256)
	if err != nil {
		return fmt.Errorf("repairfile: check local plan receipt: %w", err)
	}
	if string(b) != digest {
		return errors.New("repairfile: plan receipt does not match")
	}
	return nil
}

// Targets loads a JSON file containing approved overrides, scoped by exact device and check.
func Targets(path string) (remediate.Targets, error) {
	if path == "" {
		return remediate.Targets{}, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("repairfile: open targets: %w", err)
	}
	defer f.Close()
	limited := &io.LimitedReader{R: f, N: maxTargets + 1}
	var v remediate.Targets
	err = jsonv2.UnmarshalRead(limited, &v, jsonv2.RejectUnknownMembers(true))
	switch {
	case limited.N == 0:
		return nil, fmt.Errorf("repairfile: targets exceed %d bytes", maxTargets)
	case err != nil:
		return nil, fmt.Errorf("repairfile: decode targets: %w", err)
	case v == nil:
		return nil, errors.New("repairfile: expected a single targets object")
	}
	return v, nil
}

// Export writes one file per reviewed stage so activation cannot skip an intermediate probe.
func Export(ctx context.Context, dir string, p remediate.Plan, view func(string) string, describe func(remediate.Action) (string, string)) error {
	if err := p.Validate(); err != nil {
		return err
	}
	return publish(dir, func(tmp *store.Store) error {
		for _, d := range p.Devices {
			if err := exportDevice(ctx, tmp, d, view(d.Device.Vendor), describe); err != nil {
				return err
			}
		}
		return nil
	})
}

func exportDevice(ctx context.Context, s *store.Store, d remediate.DevicePlan, view string, describe func(remediate.Action) (string, string)) error {
	if len(d.Actions) == 0 {
		return nil
	}
	prefix := store.Name(d.Device.ID) + "/"
	var review strings.Builder
	fmt.Fprintf(&review, "%s  %s\n", term.SingleLine(d.Device.Label()), term.SingleLine(d.Device.Vendor))
	fmt.Fprintln(&review, term.SingleLine(view))
	fmt.Fprintln(&review, "按顺序逐阶段执行并完成所列验证。带有 {{secret:名称@版本}} 的文件是模板，执行端需注入对应版本。")
	for i, a := range d.Actions {
		resource, reason := describe(a)
		fmt.Fprintf(&review, "\n%03d  %s  %s  %s  %s\n", i+1, a.Status, resource, term.SingleLine(fmt.Sprint(a.Rules)), reason)
		for j, stage := range a.Stages {
			name := fmt.Sprintf("%03d-%02d.cli", i+1, j+1)
			fmt.Fprintf(&review, "  %s  %s  验证 %s  %s\n", name, term.SingleLine(stage.Name), term.SingleLine(stage.Verify), term.SingleLine(strings.Join(stage.Targets, ", ")))
			var script strings.Builder
			for _, c := range stage.Commands {
				script.WriteString(c.Text)
				script.WriteByte('\n')
			}
			if _, err := s.Write(ctx, prefix+name, []byte(script.String())); err != nil {
				return err
			}
		}
	}
	_, err := s.Write(ctx, prefix+"review.txt", []byte(review.String()))
	return err
}

// publish makes a complete bundle visible at once. A nonempty destination is preserved.
func publish(path string, fill func(*store.Store) error) error {
	path = filepath.Clean(path)
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return fmt.Errorf("repairfile: create parent: %w", err)
	}
	tmp, err := os.MkdirTemp(parent, ".baseline-plan-")
	if err != nil {
		return fmt.Errorf("repairfile: create temporary directory: %w", err)
	}
	defer os.RemoveAll(tmp)
	s, err := store.Open(tmp)
	if err != nil {
		return err
	}
	if err := fill(s); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("repairfile: publish bundle to a new directory: %w", err)
	}
	return disk.SyncDir(parent)
}
