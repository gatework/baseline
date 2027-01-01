package operator

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	domain "github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/baseline/survey"
	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/artifact"
	"github.com/gatework/netops/v2/term"
)

type invocation struct {
	scope
	publication                   cli.ExportPublication
	published                     bool
	files                         *artifact.Workspace
	id, format, out, policyDigest string
	flags, operands               []string
}

func (c *invocation) prepare(ctx context.Context, args fields) error {
	if err := c.selectEnvironment(ctx, args); err != nil {
		return err
	}
	if err := c.reportOptions(args); err != nil {
		return err
	}
	if c.id == "status" && args["group_ref"] != nil {
		ref, _ := args["group_ref"].(string)
		if !evidence.Digest(ref).Valid() {
			return op.ErrArguments
		}
		c.flags = append(c.flags, "--group-ref="+ref)
		delete(args, "group_ref")
	}
	if err := c.findingScope(ctx, args); err != nil {
		return err
	}
	if err := c.inputs(ctx, args); err != nil {
		return err
	}
	if err := c.standardOptions(args); err != nil {
		return err
	}
	if surveyOptions(c.id) {
		if value, ok := args["quorum"]; ok {
			n, err := strconv.ParseFloat(fmt.Sprint(value), 64)
			if err != nil || !(n > 0 && n <= 1) || math.IsNaN(n) {
				return errors.New("invalid quorum")
			}
			c.flags = append(c.flags, "--quorum="+strconv.FormatFloat(n, 'g', -1, 64))
			delete(args, "quorum")
		}
		if raw, ok := args["draft"]; ok {
			draft, ok := raw.(bool)
			if !ok {
				return errors.New("invalid draft option")
			}
			if draft {
				c.flags = append(c.flags, "--draft=-")
			}
			delete(args, "draft")
		}
	}
	if err := c.reference(args); err != nil {
		return err
	}
	return c.exports(args)
}

func (c *invocation) standardOptions(args fields) error {
	if c.id == "standard.save" {
		args["confirm"] = args["confirmed_preview_sha256"]
		delete(args, "confirmed_preview_sha256")
	}
	if c.id == "standard.preview" || c.id == "standard.save" {
		raw, params := args["params"]
		_, ref := args["recommendation"]
		if params == ref {
			return errors.New("choose parameters or a recommendation")
		}
		if params {
			m, ok := raw.(map[string]any)
			if !ok || len(m) == 0 {
				return errors.New("expected a parameter object")
			}
			body, err := json.Marshal(m)
			if err != nil {
				return err
			}
			args["params"] = string(body)
			// Some MCP clients materialize schema defaults even for literal
			// edits. Keep non-default sampling options for CLI rejection.
			dropSamplingDefault(args, "quorum", 0.6)
			dropSamplingDefault(args, "min-samples", survey.DefaultMinSamples)
			if args["exact-endpoints"] == false {
				delete(args, "exact-endpoints")
			}
		}
	}
	return nil
}

func dropSamplingDefault(args fields, key string, want float64) {
	switch v := args[key].(type) {
	case float64, int, int64, json.Number:
		if n, err := strconv.ParseFloat(fmt.Sprint(v), 64); err == nil && n == want {
			delete(args, key)
		}
	}
}

func (c *invocation) selectEnvironment(ctx context.Context, args fields) error {
	if c.bound {
		c.environment = cmp.Or(c.environment, "default")
		c.files = artifact.New(c.artifacts, "baseline", artifact.Options{PreserveTimes: true})
		c.flags = append(c.flags, "--environment="+c.environment)
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	layout := bootstrap.Env{Home: home, Environ: bootstrap.Environ(os.Environ()), App: "baseline"}
	request, _ := args["environment"].(string)
	name, source, profile, err := layout.ApplicationEnvironment(ctx, request)
	if err != nil {
		return err
	}
	if source == "default" && profile == nil && !c.usesArtifacts(args) {
		// Native standalone mode has no environment provenance to attest.
		profile, err = layout.ReadEnvironment(ctx, "", "")
		if err != nil || profile == nil {
			return err
		}
	}
	c.artifacts = filepath.Join(layout.EnvironmentDir(name), "artifacts")
	c.files = artifact.New(c.artifacts, "baseline", artifact.Options{PreserveTimes: true})
	c.environment = name
	if request == "" {
		c.flags = append(c.flags, "--environment="+name)
	}
	return nil
}

func (c *invocation) usesArtifacts(args fields) bool {
	return args["report_ref"] != nil || args["file"] != nil || args["policy"] != nil || args["report"] != nil || args["targets"] != nil || args["export"] != nil || strings.HasSuffix(c.id, ".export") || c.id == "survey.draft"
}

func (c *invocation) reportOptions(args fields) error {
	key := "report-format"
	if strings.HasSuffix(c.id, ".export") && c.id != "change.export" {
		key = "format"
		c.format = "json"
	}
	raw, ok := args[key]
	if !ok {
		return nil
	}
	format, ok := raw.(string)
	if !ok || !slices.Contains([]string{"json", "matrix", "table", "text", "xlsx"}, format) || format == "xlsx" && key != "format" {
		return errors.New("invalid report format")
	}
	delete(args, key)
	c.format = format
	return nil
}

func (c *invocation) inputs(ctx context.Context, args fields) error {
	for _, key := range []string{"file", "report", "policy", "targets"} {
		raw, ok := args[key]
		if !ok {
			continue
		}
		name, ok := raw.(string)
		if !ok {
			return errors.New("invalid artifact name")
		}
		kind := artifact.FileOnly
		if key == "report" {
			kind = artifact.FileOrDirectory
		}
		if key == "file" && (strings.HasPrefix(c.id, "cache.import") || c.id == "change.show_file" || c.id == "change.export") {
			kind = artifact.DirectoryOnly
		}
		local, err := c.files.Stage(ctx, name, kind)
		if err != nil {
			return err
		}
		delete(args, key)
		switch {
		case key == "policy":
			if err := c.policy(local); err != nil {
				return err
			}
			c.flags = append(c.flags, "--policy="+local)
		case key != "file":
			c.flags = append(c.flags, "--"+key+"="+local)
		case c.id == "change.show_file" || c.id == "change.export":
			c.flags = append(c.flags, "--show="+local)
		default:
			if strings.HasPrefix(c.id, "settings.") {
				if err := c.stageSettingsPolicy(ctx, name, local); err != nil {
					return err
				}
			}
			c.operands = append(c.operands, local)
		}
	}
	return nil
}

// The settings file and its referenced policy share one private staging tree.
func (c *invocation) stageSettingsPolicy(ctx context.Context, name, local string) error {
	body, _, err := bootstrap.ReadFile(ctx, local, false)
	if err != nil {
		return err
	}
	var config domain.Config
	if err := bootstrap.DecodeYAML(body, &config); err != nil {
		return err
	}
	ref := config.Policy.Path
	if ref == "" {
		return nil
	}
	if filepath.IsAbs(ref) || ref == "~" || strings.HasPrefix(ref, "~/") {
		return bootstrap.FieldError("policy")
	}
	if _, err = c.files.Stage(ctx, filepath.ToSlash(filepath.Join(filepath.Dir(name), ref)), artifact.FileOnly); err != nil {
		return bootstrap.FieldError("policy")
	}
	return nil
}

func (c *invocation) policy(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	c.policyDigest = hex.EncodeToString(h.Sum(nil))
	return nil
}

func (c *invocation) reference(args fields) error {
	ref, ok := args["reference"].(string)
	switch c.id {
	case "change.verify":
		if !ok || len(ref) != 32 || strings.Trim(ref, "0123456789abcdef") != "" {
			return errors.New("invalid execution ID")
		}
	case "change.export":
		// A staged bundle is already bound to --show by inputs.
		hasFile := slices.ContainsFunc(c.flags, func(k string) bool { return strings.HasPrefix(k, "--show=") })
		if ok == hasFile {
			return errors.New("supply a plan digest or a bundle")
		}
		if ok {
			if len(ref) != 64 || strings.Trim(ref, "0123456789abcdef") != "" {
				return errors.New("invalid plan digest")
			}
			delete(args, "reference")
			c.flags = append(c.flags, "--show="+ref)
		}
	}
	return nil
}

func (c *invocation) exports(args fields) error {
	export := strings.HasSuffix(c.id, ".export") || c.id == "survey.draft"
	if raw, exists := args["export"]; exists {
		if c.id == "check.collect" || c.id == "report.collect" || c.id == "check.live" || c.id == "report.live" {
			format, ok := raw.(string)
			if !ok || c.format != "" || !slices.Contains([]string{"json", "xlsx", "matrix", "text", "table"}, format) {
				return errors.New("invalid report export")
			}
			c.format = format
			raw = true
		}
		v, ok := raw.(bool)
		if !ok {
			return errors.New("invalid export option")
		}
		delete(args, "export")
		export = v
	}
	if !export {
		return nil
	}
	out, err := c.files.CreateOutputDir()
	if err != nil {
		return err
	}
	c.out = out
	switch c.id {
	case "change.plan":
		c.flags = append(c.flags, "--output="+filepath.Join(out, "plan"))
	case "change.export":
		c.flags = append(c.flags, "--export="+filepath.Join(out, "scripts"))
	case "survey.draft":
		c.flags = append(c.flags, "--draft="+filepath.Join(out, "policy.yaml"))
	}
	return nil
}

func (c *invocation) run(ctx context.Context, args []string, out, errOut io.Writer) int {
	if c.out != "" {
		ctx = cli.WithArtifactExport(ctx, &c.publication)
	}
	args = op.NativeArguments(args, c.flags, c.operands)
	if c.format != "" && (c.format != "json" || c.out != "") {
		return c.render(ctx, args, out, errOut)
	}
	return cli.RunOperatorEnvironment(ctx, c.environment, args, out, errOut)
}

func (c *invocation) annotateTrialPolicy(result fields) {
	if c.policyDigest != "" {
		result["policy_basis"] = "trial"
		result["policy_sha256"] = c.policyDigest
		if c.environment != "" {
			result["environment"] = c.environment
		}
	}
}

func (c *invocation) receipt(ctx context.Context, out io.Writer, code int, result fields) int {
	output := term.NewCommandOutput(out)
	output.SetRequestID(term.RequestID(ctx))
	if err := ncli.WriteResult(output, "baseline."+c.id+".v1", result, nil); err != nil {
		return cli.ExitError
	}
	output.Finish(&code)
	return code
}
