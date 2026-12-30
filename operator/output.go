package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/artifact"
)

func (c *invocation) render(ctx context.Context, args []string, out, errOut io.Writer) int {
	if c.format != "json" && c.format != "xlsx" {
		args = slices.DeleteFunc(args, func(s string) bool { return s == "--json" })
		args = op.NativeArguments(args, []string{"--format=" + c.format}, nil)
	}
	result := fields{"format": c.format}
	c.annotateTrialPolicy(result)
	ctx, committed := evidence.TrackCollection(ctx, "baseline")
	if c.out == "" {
		var body limitedText
		code := cli.RunOperatorEnvironment(ctx, c.environment, args, &body, errOut)
		if body.exceeded {
			return cli.ExitError
		}
		if id := committed(); id != "" {
			result["collection_id"] = id
		}
		result["report"] = body.String()
		return c.receipt(ctx, out, code, result)
	}
	name := "report." + c.format
	switch c.format {
	case "matrix", "table", "text":
		name = "report.txt"
	case "xlsx":
		args = op.NativeArguments(args, []string{"--export=" + filepath.Join(c.out, name)}, nil)
	}
	dest := filepath.Join(c.out, name)
	writer := io.Discard
	if c.format != "xlsx" {
		f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return cli.ExitError
		}
		writer = f
	}
	code := cli.RunOperatorEnvironment(ctx, c.environment, args, writer, errOut)
	if id := committed(); id != "" {
		result["collection_id"] = id
	}
	if c.publication.ReportID.Valid() {
		result["report_id"] = c.publication.ReportID
	}
	if f, ok := writer.(*os.File); ok {
		if err := f.Close(); err != nil {
			return cli.ExitError
		}
	}
	if info, err := os.Stat(dest); !c.publication.Blocked && err == nil && info.Mode().IsRegular() && info.Size() > 0 && (code == cli.ExitOK || code == cli.ExitFindings || code == cli.ExitIncomplete) {
		result["path"] = dest
		if c.policyDigest != "" {
			data, err := json.MarshalIndent(resultProvenance(result), "", "  ")
			if err != nil {
				return cli.ExitError
			}
			if err := os.WriteFile(filepath.Join(c.out, "provenance.json"), data, 0600); err != nil {
				return cli.ExitError
			}
		}
	} else {
		_ = os.Remove(dest)
	}
	return c.receipt(ctx, out, code, result)
}

func resultProvenance(result fields) fields {
	return fields{"policy_basis": result["policy_basis"], "policy_sha256": result["policy_sha256"], "environment": result["environment"], "format": result["format"]}
}

type limitedText struct {
	bytes.Buffer
	exceeded bool
}

func (b *limitedText) Write(p []byte) (int, error) {
	if len(p) > 16<<20-b.Len() {
		b.exceeded = true
		return 0, errors.New("report exceeds inline output limit")
	}
	return b.Buffer.Write(p)
}

func (c *invocation) finish(ctx context.Context, doc fields) (fields, error) {
	if doc == nil {
		return nil, errors.New("missing operation result")
	}
	if c.id == "collect" || c.id == "check.collect" || c.id == "report.collect" {
		if err := c.collection(ctx, doc); err != nil {
			return nil, err
		}
	}
	if c.publication.Blocked || c.files.WorkDir() == "" {
		return doc, nil
	}
	// A successful survey may have only reference evidence. Do not open
	// the artifact destination when the CLI deliberately skipped the draft.
	if c.id == "survey.draft" && doc["status"] == "partial" {
		var result struct {
			Skipped string `json:"draft_skipped"`
		}
		if raw, ok := doc["result"].(json.RawMessage); ok && json.Unmarshal(raw, &result) == nil && result.Skipped != "" {
			return op.ArtifactReceipt(doc, c.files.WorkDir(), "")
		}
	}
	ref := ""
	if c.files.HasOutput() && (doc["status"] == "ok" || doc["status"] == "findings" || doc["status"] == "partial") {
		name, files, err := c.files.PublishDirectory(ctx)
		// Scratch writes are private. The final rename is the exposure point,
		// even if the response cannot subsequently be encoded or delivered.
		c.published = mayBePublished(name, err)
		if err != nil {
			return nil, err
		}
		doc["artifacts"] = files
		ref = name
		if c.id == "change.export" && ref != "" {
			raw, err := json.Marshal(doc["result"])
			if err != nil {
				return nil, err
			}
			var result fields
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.UseNumber()
			if err := dec.Decode(&result); err != nil {
				return nil, err
			}
			result["directory"] = filepath.Join(c.out, "scripts")
			doc["result"] = result
		}
	}
	return op.ArtifactReceipt(doc, c.files.WorkDir(), ref)
}

// A rename may be applied even when the filesystem reports an error.
func mayBePublished(name string, err error) bool {
	if name != "" {
		return true
	}
	link, ok := errors.AsType[*os.LinkError](err)
	return ok && (link.Op == "renameat" || link.Op == "rename")
}

// Collections keep their normal archive and latest pointer. Export only the immutable batch.
func (c *invocation) collection(ctx context.Context, doc fields) error {
	raw, ok := doc["result"].(json.RawMessage)
	if !ok || len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var result fields
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&result); err != nil {
		return err
	}
	batch := result
	if c.id != "collect" {
		batch, _ = result["collection"].(fields)
	}
	if batch == nil {
		return nil
	}
	path, _ := batch["path"].(string)
	delete(batch, "path")
	delete(batch, "latest")
	if c.id == "collect" && batch["export"] != "hold_failed" && c.files.HasOutput() && path != "" && (doc["status"] == "ok" || doc["status"] == "partial") {
		source := artifact.New(filepath.Dir(path), "baseline", artifact.Options{PreserveTimes: true})
		defer source.Close()
		dir, err := source.Stage(ctx, filepath.Base(path), artifact.DirectoryOnly)
		if err != nil {
			return err
		}
		export := filepath.Join(c.out, "collection")
		if err := os.Rename(dir, export); err != nil {
			return err
		}
		batch["path"] = export
	}
	doc["result"] = result
	return nil
}
