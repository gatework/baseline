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
	"strconv"

	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/netops/store/artifact"
)

func (c *invocation) render(ctx context.Context, args []string, out, errOut io.Writer) int {
	if c.format != "json" && c.format != "xlsx" {
		args = slices.DeleteFunc(args, func(s string) bool { return s == "--json" })
		args = append(args, "--format="+c.format)
	}
	result := fields{"format": c.format}
	c.annotateTrialPolicy(result)
	if c.out == "" {
		var body limitedText
		code := cli.RunOperatorEnvironment(ctx, c.environment, args, &body, errOut)
		if body.exceeded {
			return cli.ExitError
		}
		result["report"] = body.String()
		return receipt(out, code, result)
	}
	name := "report." + c.format
	switch c.format {
	case "matrix", "table", "text":
		name = "report.txt"
	case "xlsx":
		args = append(args, "--export="+filepath.Join(c.out, name))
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
	if f, ok := writer.(*os.File); ok {
		if err := f.Close(); err != nil {
			return cli.ExitError
		}
	}
	if info, err := os.Stat(dest); err == nil && info.Mode().IsRegular() && info.Size() > 0 && (code == cli.ExitOK || code == cli.ExitFindings || code == cli.ExitIncomplete) {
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
	return receipt(out, code, result)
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
	if c.files.WorkDir() == "" {
		return doc, nil
	}
	ref := ""
	if c.files.HasOutput() && (doc["status"] == "ok" || doc["status"] == "findings" || doc["status"] == "incomplete") {
		name, files, err := c.files.PublishDirectory(ctx)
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
	body, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	for _, p := range [][2]string{{filepath.Join(c.files.WorkDir(), "out"), ref}, {filepath.Join(c.files.WorkDir(), "in") + string(filepath.Separator), ""}} {
		from, to := strconv.Quote(p[0]), strconv.Quote(p[1])
		body = bytes.ReplaceAll(body, []byte(from[1:len(from)-1]), []byte(to[1:len(to)-1]))
	}
	var projected fields
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&projected); err != nil {
		return nil, err
	}
	return projected, nil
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
	if c.id == "collect" && c.files.HasOutput() && path != "" && (doc["status"] == "ok" || doc["status"] == "incomplete") {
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
