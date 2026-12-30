package cli

import (
	"context"
	"errors"
	"fmt"
	"os/user"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	envindex "github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/baseline/internal/repairfile"
	"github.com/gatework/baseline/remediate"
)

func validateResume(cmd *cobra.Command, digest string) error {
	if !evidence.Digest(digest).Valid() {
		return usageError("--resume 需要完整的计划摘要")
	}
	for name := range strings.FieldsSeq("report from finding-id scope-sha256 targets topic check select exclude live snapshot inventory env-file parallel policy") {
		if cmd.Flags().Changed(name) {
			return usageError("--resume 不能同时使用 --%s", name)
		}
	}
	return nil
}

func (a *app) planPublisher(ctx context.Context) (repairfile.Publisher, error) {
	p := repairfile.Publisher{
		State: a.remediationState(),
		Protect: func(ctx context.Context, plan remediate.Plan) error {
			return a.protect(ctx, plan.Environment, "baseline-plan", plan.Digest, plan.Collections)
		},
		Index: func(ctx context.Context, plan remediate.Plan) error {
			return envindex.IndexChange(ctx, a.runtimeEnv().DatabaseTarget(plan.Environment), plan.Environment, "baseline", plan.Digest, "", "")
		},
	}
	// Remote callers may plan, but only an identified local publisher can
	// create the record used to resume a private publication.
	if a.localStandards() && operator.ManagedActor(ctx) == "" {
		u, err := user.Current()
		if err != nil {
			return p, err
		}
		if u.Uid == "" {
			return p, errors.New("无法确定本地签发用户")
		}
		p.Actor = u.Uid
	}
	return p, nil
}

func (a *app) resumePlan(cmd *cobra.Command, digest, output string) error {
	publisher, err := a.planPublisher(cmd.Context())
	if err != nil {
		return runError(err)
	}
	if publisher.Actor == "" {
		return usageError("--resume 仅限原签发用户在本机使用")
	}
	plan, unbound, err := publisher.Staged(cmd.Context(), digest, a.stateEnvironment)
	if err != nil {
		return runError(err)
	}
	return a.publishPlan(cmd, publisher, plan, output, unbound)
}

func (a *app) publishPlan(cmd *cobra.Command, publisher repairfile.Publisher, p remediate.Plan, output string, unbound bool) error {
	result, err := publisher.Publish(cmd.Context(), p, output, unbound)
	if !result.Exported {
		output = ""
	}
	if summaryErr := a.repairSummary(cmd, p, output, unbound, result); summaryErr != nil {
		return errors.Join(err, summaryErr)
	}
	if err != nil {
		if !a.json && result.Resumable {
			fmt.Fprintf(cmd.ErrOrStderr(), "计划已暂存，请在原环境使用 change --plan --resume %s 继续签发。如需导出请指定 --output。\n", p.Digest)
		}
		return term.WithIssue(runError(err), term.Issue{Code: "plan_publication_incomplete", Field: "plan", Reason: result.Stage})
	}
	return nil
}
