package bootstrap_test

import (
	"os"
	"path/filepath"
	"testing"

	nboot "github.com/gatework/netops/bootstrap"

	"github.com/gatework/baseline/internal/bootstrap"
)

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoad(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, body string
		// want returns the expected source and policy path for a home.
		want     func(home string) (source, policy string)
		inline   bool
		policyOK bool
	}{
		{"policy path relative to the file", "snapshot: reviewed\npolicy: policy.yml\n",
			func(h string) (string, string) {
				return filepath.Join(h, "backups"), filepath.Join(h, ".gatework", "policy.yml")
			}, false, false},
		{"inline policy", "snapshot: reviewed\npolicy:\n  layers:\n    - name: default\n      disable: [ntp.auth]\n",
			func(string) (string, string) { return "/data/b", "" }, true, true},
		{"no policy", "snapshot: reviewed\n",
			func(h string) (string, string) { return filepath.Join(h, ".gatework", "b"), "" }, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			write(t, filepath.Join(home, ".gatework", "baseline.yml"), tt.body)
			path := bootstrap.Discover("", map[string]string{}, home)
			if path != filepath.Join(home, ".gatework", "baseline.yml") {
				t.Fatalf("discovered %q", path)
			}
			c, err := bootstrap.Load(t.Context(), path, home)
			if err != nil {
				t.Fatal(err)
			}
			_, policy := tt.want(home)
			if c.Snapshot != "reviewed" || c.Policy.Path != policy || (c.Policy.Inline != nil) != tt.inline {
				t.Errorf("config %+v", c)
			}
			if tt.policyOK {
				if _, err := bootstrap.LoadPolicy(c.Policy); err != nil {
					t.Errorf("policy: %v", err)
				}
			}
		})
	}
}

func TestLoad_rejectsUnknownKeys(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "baseline.yml")
	write(t, path, "sorce: x\n")
	if _, err := bootstrap.Load(t.Context(), path, ""); err == nil {
		t.Fatal("typo accepted")
	}
}

func TestLoad_example(t *testing.T) {
	t.Parallel()
	c, err := bootstrap.Load(t.Context(), filepath.Join("..", "..", "examples", "baseline.yml"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pol, err := bootstrap.LoadPolicy(c.Policy)
	if err != nil {
		t.Fatal(err)
	}
	cat, err := bootstrap.Catalog(pol)
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.Validate(cat.IDs()); err != nil {
		t.Fatal(err)
	}
}

func TestBackupDirectoryUsesPublishedLayout(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	path := filepath.Join(home, "settings.yml")
	write(t, path, "backup_dir: archive\n")
	cfg, err := bootstrap.Load(t.Context(), path, home)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(home, "archive")
	if cfg.BackupDir != root || cfg.Source != filepath.Join(root, "latest") {
		t.Fatalf("backup %q, source %q", cfg.BackupDir, cfg.Source)
	}
	if got := bootstrap.EnvironmentCollectionDir(nboot.Env{Home: home}, cfg.BackupDir, "campus"); got != filepath.Join(root, "environments", "campus") {
		t.Fatalf("environment backup root %q", got)
	}
}
