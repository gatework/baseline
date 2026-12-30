package bootstrap

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"time"

	"go.yaml.in/yaml/v3"

	ncboot "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/netops/v2/assess"
	textrule "github.com/gatework/netops/v2/baseline"
	"github.com/gatework/netops/v2/batch"
	nbootstrap "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/governance"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/check"
	"github.com/gatework/baseline/internal/inventory"
	"github.com/gatework/baseline/internal/source"
	"github.com/gatework/baseline/internal/workflow"
	"github.com/gatework/baseline/policy"
	"github.com/gatework/baseline/survey"
	"github.com/gatework/baseline/vendors"
	"github.com/gatework/baseline/vendors/comware"
	"github.com/gatework/baseline/vendors/nxos"
)

// Name is the tool name in the shared gatework layout.
const Name = "baseline"

// Config holds the resolved baseline.yml of the selected environment.
// Relative references are resolved against the document directory.
type Config struct {
	Logger     *slog.Logger `yaml:"-"`
	NoSettings bool         `yaml:"-"`
	compiled   *compiledPolicy
	naming     *inventory.Naming
	Change     struct {
		MaxDevices *int   `yaml:"max_devices,omitempty"`
		Window     string `yaml:"window_utc,omitempty"`
	} `yaml:"change,omitempty"`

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
	batchesDir   string
	// Policy is the baseline policy: a file path, or the policy document
	// itself written inline under the key.
	Policy Policy `yaml:"policy,omitempty"`
	Naming struct {
		Pattern string            `yaml:"pattern,omitempty"`
		Roles   map[string]string `yaml:"roles,omitempty"`
	} `yaml:"naming,omitempty"`
	// Vendors maps inventory vendor keys to extractor names.
	Vendors        map[string]string `yaml:"vendors,omitempty"`
	Workers        int               `yaml:"parallel,omitempty"`
	ModuleParallel int               `yaml:"-" json:"-"`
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
	c, err := ParseSettings(document, env)
	c.NoSettings = disabled
	return c, err
}

// ParseSettings decodes the application document and validates its local structure.
func ParseSettings(document nbootstrap.SettingsFile, env nbootstrap.Env) (Config, error) {
	home := env.Home
	c := Config{Workers: batch.DefaultWorkers}
	if document.Path != "" {
		if err := nbootstrap.DecodeYAML(document.Body, &c); err != nil {
			return Config{}, fmt.Errorf("bootstrap: %s: %w", document.Path, err)
		}
	}
	if env.Managed() {
		n, err := nbootstrap.ModuleParallel(document.Body)
		if err != nil {
			return Config{}, err
		}
		c.ModuleParallel = n
	}
	if c.Snapshot != "" && !evidence.Digest(c.Snapshot).Valid() {
		return Config{}, nbootstrap.FieldError("snapshot")
	}
	if c.Workers < 1 || c.Workers > nbootstrap.MaxActiveDevices {
		return Config{}, nbootstrap.FieldError("parallel")
	}
	if err := vendors.ValidateAliases(c.Vendors); err != nil {
		return Config{}, nbootstrap.FieldError("vendors")
	}
	rules, err := c.namingRules()
	if err != nil {
		return Config{}, nbootstrap.FieldError("naming")
	}
	c.naming = rules
	if _, err := c.ChangePolicy(); err != nil {
		return Config{}, err
	}
	dir := filepath.Dir(document.Path)
	c.settingsPath = document.Path
	c.SSH.KnownHosts = nbootstrap.ResolvePath(c.SSH.KnownHosts, dir, home)
	c.Inventory = nbootstrap.ResolvePath(c.Inventory, dir, home)
	c.Policy.Path = nbootstrap.ResolvePath(c.Policy.Path, dir, home)
	if env.Managed() {
		if c.BackupDir != "" || c.Environment != "" {
			return Config{}, fmt.Errorf("%w: remove backup_dir and environment, use netops settings paths --module baseline", nbootstrap.ErrConfig)
		}
		c.SSH.KnownHosts, err = env.ManagedKnownHosts(c.SSH.KnownHosts)
		if err != nil {
			return Config{}, err
		}
		for _, path := range []string{c.Policy.Path, c.Inventory} {
			if err := env.CheckConfigPath(path); err != nil {
				return Config{}, err
			}
		}
		c.BindCollections(env.Paths(""))
	} else {
		c.BackupDir = cmp.Or(nbootstrap.ResolvePath(c.BackupDir, dir, home), env.CollectionDir())
		c.Source = cmp.Or(nbootstrap.ResolvePath(c.Source, dir, home), store.LatestDir(c.BackupDir))
	}
	return c, nil
}

// ChangePolicy converts independent operator settings to the shared wave gate.
func (c *Config) ChangePolicy() (governance.Policy, error) {
	policy := governance.Policy{RequireTicket: true}
	if limit := c.Change.MaxDevices; limit != nil {
		if *limit < 1 {
			return governance.Policy{}, nbootstrap.FieldError("change.max_devices")
		}
		policy.MaxDevices = map[governance.Class]int{governance.ClassNormal: *limit}
	}
	if text := c.Change.Window; text != "" {
		window, err := governance.ParseWindow(text, time.UTC)
		if err != nil {
			return governance.Policy{}, nbootstrap.FieldError("change.window_utc")
		}
		policy.Windows = []governance.Window{window}
	}
	return policy, nil
}

type compiledPolicy struct {
	policy  *policy.Policy
	catalog *assess.Catalog[*baseline.Posture]
}

// Compile freezes policy and catalog together for an invocation. Call this
// after applying overrides and before selecting any inspection targets.
func (c *Config) Compile(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.compiled != nil {
		return nil
	}
	pol, err := LoadPolicy(ctx, c.Policy)
	if err != nil {
		return fmt.Errorf("%w: %w", nbootstrap.FieldError("policy"), err)
	}
	catalog, err := Catalog(pol)
	if err != nil {
		return fmt.Errorf("%w: %w", nbootstrap.FieldError("policy"), err)
	}
	c.compiled = &compiledPolicy{pol, catalog}
	return nil
}

// WithPolicy returns a copy bound to a replacement declaration. The compiled
// catalog always belongs to the matching declaration, even for policy trials.
func (c *Config) WithPolicy(p Policy) Config {
	copyOf := *c
	copyOf.compiled = nil
	copyOf.Policy = p
	return copyOf
}

// CompiledPolicy gives offline analyses the exact policy used by the catalog.
func (c *Config) CompiledPolicy(ctx context.Context) (*policy.Policy, error) {
	if err := c.Compile(ctx); err != nil {
		return nil, err
	}
	return c.compiled.policy, nil
}

// CheckCatalog returns the compiled catalog without opening any evidence.
func (c *Config) CheckCatalog(ctx context.Context) (*assess.Catalog[*baseline.Posture], error) {
	if err := c.Compile(ctx); err != nil {
		return nil, err
	}
	return c.compiled.catalog, nil
}

// Classify projects naming labels for selection without changing inventory identity.
func (c *Config) Classify(d device.Device) device.Device {
	if c.naming == nil {
		return d
	}
	return c.naming.Classify(d)
}

// OpenArchive returns the planned members with their verified companion identities.
func OpenArchive(ctx context.Context, root string) (*backup.Directory, error) {
	return source.OpenArchive(ctx, root)
}

// App is the wired application.
type App struct {
	Runner  *workflow.Runner
	Catalog *assess.Catalog[*baseline.Posture]
	Policy  *policy.Policy
	Naming  *inventory.Naming
}

// Build wires the application for c. An empty policy path uses the empty
// policy: every check with its default parameters.
func Build(c Config, logger *slog.Logger) (*App, error) {
	return BuildAt(context.Background(), c, logger, time.Now)
}

// BuildAt constructs an application with the supplied inspection clock.
func BuildAt(ctx context.Context, c Config, logger *slog.Logger, now func() time.Time) (*App, error) {
	naming, err := c.namingRules()
	if err != nil {
		return nil, err
	}
	return build(ctx, c, logger, naming, now)
}

func (c *Config) namingRules() (*inventory.Naming, error) {
	if c.naming != nil {
		return c.naming, nil
	}
	return inventory.NewNaming(cmp.Or(c.Naming.Pattern, inventory.DefaultPattern), c.Naming.Roles)
}

func build(ctx context.Context, c Config, logger *slog.Logger, naming *inventory.Naming, now func() time.Time) (*App, error) {
	if c.Source == "" {
		return nil, errors.New("bootstrap: no source directory")
	}
	src := source.NewBatch(c.Source, c.Environment, ncboot.CleanConfig)
	if c.Pinned != nil {
		src = source.NewPinnedSet(c.Pinned, ncboot.CleanConfig)
	}
	return buildSource(ctx, c, logger, naming, now, src)
}

func buildSource(ctx context.Context, c Config, logger *slog.Logger, naming *inventory.Naming, now func() time.Time, src workflow.Source) (*App, error) {
	if err := c.Compile(ctx); err != nil {
		return nil, err
	}
	pol, catalog := c.compiled.policy, c.compiled.catalog
	runner, err := workflow.New(src, vendors.New(c.Vendors), pol, catalog, workflow.Options{
		Workers: c.Workers, Classify: naming.Classify, Logger: logger,
		Now: now, ValidateParams: check.ValidateParams, SensitiveParam: check.SensitiveParam, ObservedRules: survey.ObservedRules, WiredAccess: check.WiredAccess,
	})
	if err != nil {
		return nil, err
	}
	return &App{Runner: runner, Catalog: catalog, Policy: pol, Naming: naming}, nil
}

// LoadPolicy reads the policy: inline, from its path, or the empty policy.
func LoadPolicy(ctx context.Context, p Policy) (*policy.Policy, error) {
	body := []byte("layers: []\n")
	switch {
	case p.Inline != nil:
		body = p.Inline
	case p.Path != "":
		var err error
		if body, _, err = nbootstrap.ReadFile(ctx, p.Path, false); err != nil {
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
