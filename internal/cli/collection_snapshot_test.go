package cli_test

import (
	"encoding/json"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/gatework/baseline/internal/cli"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/store/backup"
	"github.com/gatework/netops/store/snapshot"
)

func TestCollectionStatusReadsFixedSnapshot(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	addr := netip.MustParseAddr("192.0.2.197")
	record := capture.Output{Command: "show running-config", Prompt: "LAB-LEAF#", Raw: "show running-config\n!Command: show running-config\nversion 10.4\nhostname LAB-LEAF\nfeature ospf\nLAB-LEAF#"}
	if err := snapshot.WriteDir(t.Context(), filepath.Join(root, addr.String()), capture.Capture{Host: addr, Outputs: []capture.Output{record}}); err != nil {
		t.Fatal(err)
	}
	for _, flags := range [][]string{nil, {"--select", addr.String()}} {
		args := append([]string{"collection", "status", fixtureBackup, root, "--json"}, flags...)
		code, body, msg := runStreams(t, args...)
		var out struct{ Result backup.Observations }
		if err := json.Unmarshal([]byte(body), &out); err != nil || code != cli.ExitOK || out.Result.Counts.Available != 1 || len(out.Result.Records) != 1 || out.Result.Records[0].Digest == "" {
			t.Fatalf("status %d %+v %v %s", code, out.Result.Counts, err, msg)
		}
	}
}
