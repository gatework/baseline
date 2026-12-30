package operator

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/netops/v2/store/artifact"
)

func TestLinkedExportVisibilityTracksRename(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name            string
		visible, failed bool
	}{
		{"cancel_before_publish", false, true},
		{"empty", false, false},
		{"receipt_failure", true, true},
		{"partial", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			c := invocation{id: "report.export", files: artifact.New(root, "baseline", artifact.Options{})}
			defer c.files.Close()
			dir, err := c.files.CreateOutputDir()
			if err != nil {
				t.Fatal(err)
			}
			if tc.name != "empty" {
				if err := os.WriteFile(filepath.Join(dir, "report.json"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			doc := fields{"status": "partial"}
			switch tc.name {
			case "cancel_before_publish":
				cancel()
			case "receipt_failure":
				doc["result"] = make(chan struct{})
			}
			_, err = c.finish(ctx, doc)
			if (err != nil) != tc.failed || c.published != tc.visible {
				t.Fatalf("visible %t, err %v", c.published, err)
			}
			files, err := os.ReadDir(root)
			if err != nil || (len(files) > 0) != tc.visible {
				t.Fatalf("published %v, err %v", files, err)
			}
		})
	}
}

func TestLinkedExportKeepsProtectionOnRootRenameError(t *testing.T) {
	t.Parallel()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	// Workspace publishes with os.Root.Rename. Use its actual error shape.
	err = root.Rename(".pending", "published")
	if err == nil || !mayBePublished("", err) {
		t.Fatalf("failed rename lost protection: %v", err)
	}
	if mayBePublished("", context.Canceled) || mayBePublished("", nil) {
		t.Fatal("definite pre-rename failure retained protection")
	}
}
