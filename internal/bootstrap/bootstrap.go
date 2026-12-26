package bootstrap

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"go.yaml.in/yaml/v3"

	ncboot "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/netops/assess"
	textrule "github.com/gatework/netops/baseline"
	nbootstrap "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/backup"
	"github.com/gatework/netops/store/snapshot"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/inventory"
	"github.com/gatework/baseline/internal/source"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/policy"
	"github.com/gatework/baseline/report"
	"github.com/gatework/baseline/survey"
	"github.com/gatework/baseline/vendors"
	"github.com/gatework/baseline/vendors/comware"
	"github.com/gatework/baseline/vendors/nxos"
)

// Name is the tool name in the shared gatework layout.
const Name = "baseline"

// Config is the tool configuration file baseline.yml, found as
// $BASELINE_CONFIG, ./baseline.yml, then ~/.gatework/baseline.yml. Relative
// paths resolve against the file's directory, "~" against the home
// directory.
type Config struct {
	Environment string        `yaml:"environment,omitempty"`
	MaxAge      time.Duration `yaml:"-"`
	Pinned      *snapshot.Set `yaml:"-"`
	Source      string        `yaml:"-"`
	Snapshot    string        `yaml:"snapshot,omitempty"`
	Inventory   string        `yaml:"inventory,omitempty"`
	BackupDir   string        `yaml:"backup_dir,omitempty"`
	SSH         struct {
		Port       uint16 `yaml:"port,omitempty"`
		KnownHosts string `yaml:"known_hosts,omitempty"`
	} `yaml:"ssh,omitempty"`
	settingsPath string
	// Policy is the baseline policy: a file path, or the policy document
	// itself written inline under the key.
	Policy Policy `yaml:"policy,omitempty"`
	Naming struct {
		Pattern string            `yaml:"pattern,omitempty"`
		Roles   map[string]string `yaml:"roles,omitempty"`
	} `yaml:"naming,omitempty"`
	// Vendors maps inventory vendor keys to extractor names.
	Vendors map[string]string `yaml:"vendors,omitempty"`
	Workers int               `yaml:"parallel,omitempty"`
}

// Policy is the policy entry of baseline.yml: a path or an inline
// document. The zero value is the empty policy.
type Policy struct {
	Path   string
	Inline []byte
}

// UnmarshalYAML accepts a scalar path or an inline mapping.
func (p *Policy) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		p.Path = n.Value
		return nil
	case yaml.MappingNode:
		body, err := yaml.Marshal(n)
		if err != nil {
			return fmt.Errorf("bootstrap: policy: %w", err)
		}
		p.Inline = body
		return nil
	case yaml.DocumentNode, yaml.SequenceNode, yaml.AliasNode:
	}
	return fmt.Errorf("%w: policy must be a path or a mapping", ErrConfig)
}

// ErrConfig reports an invalid baseline.yml.
var ErrConfig = errors.New("bootstrap: invalid configuration")

// Discover returns the configuration path to read: explicit when given,
// otherwise the netops discovery of baseline.yml ("" when none exists).
func Discover(explicit string, environ map[string]string, home string) string {
	if explicit != "" {
		return nbootstrap.ResolvePath(explicit, ".", home)
	}
	return nbootstrap.Env{App: Name, Environ: environ, Home: home}.Discover()
}

// Load reads the configuration at path; "" yields the defaults. A
// discovered file must exist; an explicit one is reported when missing.
func Load(ctx context.Context, path, home string) (Config, error) {
	if path == "" {
		return LoadSettings(ctx, "", nil, home, true)
	}
	return LoadSettings(ctx, path, nil, home, false)
}

// LoadSettings reads the selected document and resolves its file references.
func LoadSettings(ctx context.Context, explicit string, environ map[string]string, home string, disabled bool) (Config, error) {
	env := nbootstrap.Env{App: Name, Home: home, Environ: environ}
	document, err := env.ReadSettings(ctx, explicit, disabled)
	if err != nil {
		return Config{}, err
	}
	return parseSettings(document, env)
}

func parseSettings(document nbootstrap.SettingsFile, env nbootstrap.Env) (Config, error) {
	home := env.Home
	var c Config
	if document.Path != "" {
		if err := nbootstrap.DecodeYAML(document.Body, &c); err != nil {
			return Config{}, fmt.Errorf("bootstrap: %s: %w", document.Path, err)
		}
	}
	dir := filepath.Dir(document.Path)
	c.settingsPath = document.Path
	c.SSH.KnownHosts = nbootstrap.ResolvePath(c.SSH.KnownHosts, dir, home)
	c.Inventory = nbootstrap.ResolvePath(c.Inventory, dir, home)
	c.BackupDir = cmp.Or(nbootstrap.ResolvePath(c.BackupDir, dir, home), env.CollectionDir())
	c.Source = cmp.Or(nbootstrap.ResolvePath(c.Source, dir, home), store.LatestDir(c.BackupDir))
	c.Policy.Path = nbootstrap.ResolvePath(c.Policy.Path, dir, home)
	return c, nil
}

// ValidateSettings checks the document's naming rules and resolves its policy with
// the same catalog used for inspections. It does not open a device or an archive.
func ValidateSettings(document nbootstrap.SettingsFile, env nbootstrap.Env) error {
	c, err := parseSettings(document, env)
	if err != nil {
		return err
	}
	if _, err := c.namingRules(); err != nil {
		return nbootstrap.FieldError("naming")
	}
	pol, err := LoadPolicy(c.Policy)
	if err != nil {
		return nbootstrap.FieldError("policy")
	}
	if _, err := Catalog(pol); err != nil {
		return nbootstrap.FieldError("policy")
	}
	return nil
}

// OpenArchive returns the planned members with their verified companion identities.
func OpenArchive(ctx context.Context, root string) (*backup.Directory, error) {
	return source.OpenArchive(ctx, root)
}

// App is the wired application.
type App struct {
	// Observations returns the evidence used by checked devices, or verifies
	// the selected saved configurations when checked is nil (collection status).
	Observations func(context.Context, []device.Device, []report.Device) (backup.Observations, error)
	Runner       *workflow.Runner
	Catalog      *assess.Catalog[*baseline.Posture]
	Policy       *policy.Policy
	Naming       *inventory.Naming
}

// Build wires the application for c. An empty policy path uses the empty
// policy: every check with its default parameters.
func Build(c Config, logger *slog.Logger) (*App, error) {
	return BuildAt(c, logger, time.Now)
}

// BuildAt constructs an application with the supplied inspection clock.
func BuildAt(c Config, logger *slog.Logger, now func() time.Time) (*App, error) {
	naming, err := c.namingRules()
	if err != nil {
		return nil, err
	}
	return build(c, logger, naming, now)
}

func (c Config) namingRules() (*inventory.Naming, error) {
	return inventory.NewNaming(cmp.Or(c.Naming.Pattern, inventory.DefaultPattern), c.Naming.Roles)
}

func build(c Config, logger *slog.Logger, naming *inventory.Naming, now func() time.Time) (*App, error) {
	if c.Source == "" {
		return nil, errors.New("bootstrap: no source directory")
	}
	src := source.NewBatch(c.Source, c.Environment, ncboot.CleanConfig)
	if c.Pinned != nil {
		src = source.NewPinnedSet(c.Pinned, ncboot.CleanConfig)
	}
	app, err := buildSource(c, logger, naming, now, src)
	if err != nil {
		return nil, err
	}
	app.Observations = func(ctx context.Context, devices []device.Device, checked []report.Device) (backup.Observations, error) {
		return src.Observations(ctx, devices, checked)
	}
	return app, nil
}

func buildSource(c Config, logger *slog.Logger, naming *inventory.Naming, now func() time.Time, src workflow.Source) (*App, error) {
	pol, err := LoadPolicy(c.Policy)
	if err != nil {
		return nil, err
	}
	catalog, err := Catalog(pol)
	if err != nil {
		return nil, err
	}
	runner, err := workflow.New(src, vendors.New(c.Vendors), pol, catalog, workflow.Options{
		Workers: c.Workers, Classify: naming.Classify, Logger: logger,
		Now: now, ValidateParams: check.ValidateParams, SensitiveParam: check.SensitiveParam, Observed: survey.Observed, WiredAccess: check.WiredAccess,
	})
	if err != nil {
		return nil, err
	}
	return &App{Runner: runner, Catalog: catalog, Policy: pol, Naming: naming}, nil
}

// LoadPolicy reads the policy: inline, from its path, or the empty policy.
func LoadPolicy(p Policy) (*policy.Policy, error) {
	body := []byte("layers: []\n")
	switch {
	case p.Inline != nil:
		body = p.Inline
	case p.Path != "":
		var err error
		if body, err = os.ReadFile(p.Path); err != nil {
			return nil, fmt.Errorf("bootstrap: %w", err)
		}
	}
	return policy.Decode(body)
}

// Catalog builds the check catalog: the vendor-neutral checks, the
// built-in vendor text rules and the policy's custom text rules.
func Catalog(pol *policy.Policy) (*assess.Catalog[*baseline.Posture], error) {
	packs := map[string][]textrule.Rule{}
	for name, load := range map[string]func() ([]textrule.Rule, error){comware.Name: comware.Rules, nxos.Name: nxos.Rules} {
		rules, err := load()
		if err != nil {
			return nil, fmt.Errorf("bootstrap: %s rules: %w", name, err)
		}
		packs[name] = rules
	}
	known := vendors.New(nil).Names()
	for dialect, rules := range pol.TextRules() {
		if !slices.Contains(known, dialect) {
			return nil, fmt.Errorf("%w: text_rules dialect %q must be one of %v", policy.ErrInvalid, dialect, known)
		}
		packs[dialect] = append(packs[dialect], rules...)
	}
	var extra []check.Rule
	for _, d := range slices.Sorted(maps.Keys(packs)) {
		rules, err := check.Text(d, packs[d])
		if err != nil {
			return nil, err
		}
		extra = append(extra, rules...)
	}
	catalog, err := check.New(extra...)
	if err != nil {
		return nil, err
	}
	if err := pol.ValidateParameters(catalog.Metas()); err != nil {
		return nil, err
	}
	return catalog, nil
}
