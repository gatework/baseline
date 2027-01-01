package cli

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/term"
)

func standardStep(environment, action string, args ...string) string {
	return cliPrefix() + " " + term.ShellCommand(append([]string{"standard", action, "--environment", environment}, args...))
}

// Use the evaluated intent only. Replaying original argv would also copy
// pagination, process settings and potentially private waiver fields.
func (e *standardEdit) stepArgs(before *previousRequirements) []string {
	if e.From != "" {
		return []string{"--from", e.From}
	}
	if e.Waiver != "" || term.SingleLine(e.Scope) != e.Scope || strings.ContainsRune(e.Scope, '"') {
		return nil
	}
	args := []string{"--snapshot", e.Snapshot, "--select", e.Scope, "--check", e.Check}
	if e.Recommendation != "" {
		args = append(args, "--recommendation", e.Recommendation, "--min-samples", strconv.Itoa(e.MinSamples),
			"--quorum", strconv.FormatFloat(e.Quorum, 'g', -1, 64))
		if e.Exact {
			args = append(args, "--exact-endpoints")
		}
	} else {
		if before == nil || before.stepParams == "" || term.SingleLine(before.stepParams) != before.stepParams {
			return nil
		}
		args = append(args, "--params", before.stepParams)
	}
	for _, plan := range e.ReviewPlans {
		args = append(args, "--review-plan", plan)
	}
	return args
}

func (e *standardEdit) writeSaveStep(w io.Writer, p StandardPreview, name string) {
	args := e.stepArgs(p.Before)
	if len(args) == 0 {
		fmt.Fprintf(w, textStandardManualSave, name, p.PreviewDigest)
		return
	}
	args = append(args, "--name", name, "--confirm", string(p.PreviewDigest))
	fmt.Fprintf(w, textStandardSaveStep, standardStep(p.Environment, "save", args...))
}

func (p *previousRequirements) target() string {
	if p == nil {
		return ""
	}
	return p.stepParams
}

func standardTarget(change, expires string) string {
	if expires != "" {
		return fmt.Sprintf(textStandardRenewalTarget, term.SingleLine(expires))
	}
	return term.SingleLine(change)
}
