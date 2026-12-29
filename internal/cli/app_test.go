package cli

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/operator"
)

func TestForegroundCollectionLimits(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	path := filepath.Join(home, "baseline.yml")
	if err := os.WriteFile(path, []byte("parallel: 24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, service string
		args          []string
		linked        bool
		limit, slots  int
	}{
		{name: "setting", args: []string{"collect", "--dry-run"}, slots: 24},
		{name: "override", args: []string{"collect", "--all", "--parallel", "50"}, slots: 50},
		{name: "outer cap", args: []string{"collect", "--all", "--parallel", "50"}, limit: 8, slots: 8},
		{name: "service", args: []string{"collect", "--all", "--parallel", "50"}, service: "1", slots: 4},
		{name: "linked", args: []string{"collect", "--all"}, linked: true},
		{name: "inspection", args: []string{"check", "--collect", "--all", "--parallel", "50"}, slots: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := app{env: Env{Home: home, linked: tc.linked, Environ: map[string]string{"GATEWORK_SERVICE_LIMITS": tc.service}}}
			args := append([]string{"--settings", path}, tc.args...)
			ctx, err := a.env.processLimits(operator.WithParallelLimit(t.Context(), tc.limit), args)
			if err != nil {
				t.Fatal(err)
			}
			root := a.root()
			cmd, _, err := root.Find(tc.args)
			if err != nil {
				t.Fatal(err)
			}
			// Stop after Cobra has resolved the command. No inventory or device I/O.
			var b *budget.Budget
			cmd.RunE = func(c *cobra.Command, _ []string) error {
				b = budget.FromContext(c.Context())
				return nil
			}
			root.SetArgs(args)
			if err := root.ExecuteContext(ctx); err != nil {
				t.Fatal(err)
			}
			if tc.linked {
				if b != nil {
					t.Fatal("linked command installed a foreground budget")
				}
				return
			}
			if b == nil {
				t.Fatal("missing local budget")
			}
			// Reserve the connector's default dialogue size without allocating it.
			host := netip.MustParseAddr("192.0.2.4")
			for i := range tc.slots {
				_, release, err := b.TryAcquire(ctx, host, 64<<20)
				if err != nil {
					t.Fatalf("slot %d of %d: %v", i+1, tc.slots, err)
				}
				t.Cleanup(release)
			}
			if _, release, err := b.TryAcquire(ctx, host, 64<<20); err == nil {
				release()
				t.Fatalf("more than %d slots admitted", tc.slots)
			}
		})
	}
}
