package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/spf13/cobra"

	"github.com/gatework/baseline/report"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/disk"
	"github.com/gatework/netops/v2/term"
)

// Use a single non-hidden component shared by the native and evidence readers.
var reportName = regexp.MustCompile(nboot.EnvironmentNamePattern)

func validReportName(name string) bool { return reportName.MatchString(name) }

func invalidReportName(flag string) error {
	return usageError("--%s 需要 1–64 位报告名，首位为英文字母或数字，其余还可用 - 和 _", flag)
}

// namedReport resolves an environment artifact without creating directories.
// Keep the reference separate for the confined assessment reader.
func (a *app) namedReport(env, name string) (dir, ref string, err error) {
	if !validReportName(name) {
		return "", "", invalidReportName("from")
	}
	layout := a.runtimeEnv()
	base := layout.EnvironmentDir(env)
	if env == "" || base == "" {
		return "", "", usageError("请用 --environment 指定报告所属环境")
	}
	dir = filepath.Join(base, "artifacts")
	if err := nboot.CheckManagedPath(layout.DataRoot(), filepath.Join(dir, name)); err != nil {
		return "", "", err
	}
	return dir, name, nil
}

func (a *app) saveDestination(ctx context.Context, name string, r report.Report) (string, error) {
	_, env, members, err := a.snapshotInventory(ctx)
	if err != nil {
		return "", err
	}
	if members == nil || env == "" || env != r.Environment || r.PolicyBasis != policyFormal || r.PolicyDigest != "" {
		return "", usageError("--save 需要当前环境的正式报告")
	}
	// Apply the same identity binding that a later --from read will require.
	binding := reportBinding{environment: env, members: members}
	for i := range r.Devices {
		d := &r.Devices[i]
		if err := binding.check(d.Device, d.Source.Environment); err != nil {
			return "", err
		}
	}
	dir, ref, err := a.namedReport(env, name)
	if err != nil {
		return "", err
	}
	dest := filepath.Join(dir, ref)
	// Reject existing references before acquiring any holds. The bundle
	// publisher independently enforces exclusivity at publication time.
	if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return "", runError(err)
		}
		return "", term.WithIssue(usageError("报告 %s 已存在，请改用新的 --save 名称", name),
			term.Issue{Code: "report_exists", Field: "save"})
	}
	if err := disk.PrepareDir(dir); err != nil {
		return "", runError(err)
	}
	return dest, nil
}

// A named receipt is portable within the environment. Never expose host paths
// or inline the report itself, even if it would fit in the command envelope.
type saveReceipt struct {
	Name        string          `json:"name"`
	Environment string          `json:"environment"`
	Manifest    evidence.Digest `json:"manifest_sha256"`
	ReportID    evidence.Digest `json:"report_id,omitempty"`
	Parts       int             `json:"parts"`
	Devices     int             `json:"devices"`
	Summary     report.Summary  `json:"summary"`
}

func namedReceipt(name, env string, r bundleReceipt) saveReceipt {
	return saveReceipt{
		Name: name, Environment: env, Manifest: r.Manifest, ReportID: r.ReportID,
		Parts: r.Parts, Devices: r.Devices, Summary: r.Summary,
	}
}

func printSavedReport(cmd *cobra.Command, o checkOptions, r bundleReceipt) error {
	next := issueCommand("list", issueScopeArgs(cmd, o)...)
	_, err := fmt.Fprintf(cmd.OutOrStdout(), "已保存报告 %s（%d 台设备，%d 个分片）\n清单 SHA256  %s\n查看问题  %s\n",
		o.save, r.Devices, r.Parts, r.Manifest, next)
	return runError(err)
}
