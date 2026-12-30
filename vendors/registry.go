package vendors

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/device"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/vendors/alteon"
	"github.com/gatework/baseline/vendors/comware"
	"github.com/gatework/baseline/vendors/hillstone"
	"github.com/gatework/baseline/vendors/ios"
	"github.com/gatework/baseline/vendors/nxos"
	"github.com/gatework/baseline/vendors/panos"
)

var (
	_ baseline.Extractor = (*comware.Extractor)(nil)
	_ baseline.Extractor = (*nxos.Extractor)(nil)
	_ baseline.Extractor = (*ios.Extractor)(nil)
	_ baseline.Extractor = (*hillstone.Extractor)(nil)
	_ baseline.Extractor = (*panos.Extractor)(nil)
	_ baseline.Extractor = (*alteon.Extractor)(nil)
)

// DefaultAliases maps inventory vendor keys (net-connector platform names)
// to extractors.
func DefaultAliases() map[string]string {
	return map[string]string{
		"h3c": comware.Name, "h3c_wireless": comware.Name, "comware": comware.Name, "hp_comware": comware.Name,
		"cisco_nxos": nxos.Name, "nxos": nxos.Name,
		"cisco_ios": ios.Name, "cisco_xe": ios.Name, "ios": ios.Name, "centec": ios.Name,
		"hillstone": hillstone.Name, "palo_alto": panos.Name, "panos": panos.Name, "radware": alteon.Name, "alteon": alteon.Name,
	}
}

// Registry selects extractors. It is immutable and safe for concurrent
// use.
type Registry struct {
	byName  map[string]baseline.Extractor
	aliases map[string]string
}

// ValidateAliases rejects ambiguous case variants and unknown extractors
// before a configuration is used for acquisition or replay. An explicit
// alias may still override a built-in mapping.
func ValidateAliases(aliases map[string]string) error {
	if len(aliases) == 0 {
		return nil
	}
	reg := New(nil)
	seen := make(map[string]bool, len(aliases))
	for _, alias := range slices.Sorted(maps.Keys(aliases)) {
		key := strings.ToLower(alias)
		switch {
		case key == "" || strings.TrimSpace(key) != key:
			return fmt.Errorf("vendors: empty or padded alias")
		case seen[key]:
			return fmt.Errorf("vendors: duplicate case-insensitive alias %q", alias)
		case reg.byName[aliases[alias]] == nil:
			return fmt.Errorf("vendors: alias %q names an unknown extractor", alias)
		}
		seen[key] = true
	}
	return nil
}

// New returns a registry of every built-in extractor. aliases add to or
// override DefaultAliases. Use ValidateAliases for operator-provided maps.
func New(aliases map[string]string) *Registry {
	r := &Registry{byName: map[string]baseline.Extractor{}, aliases: DefaultAliases()}
	for _, x := range []baseline.Extractor{
		comware.New(), nxos.New(), ios.New(), hillstone.New(), panos.New(), alteon.New(),
	} {
		r.byName[x.Vendor()] = x
	}
	for _, k := range slices.Sorted(maps.Keys(aliases)) {
		r.aliases[strings.ToLower(k)] = aliases[k]
	}
	return r
}

// Names returns the extractor names, sorted.
func (r *Registry) Names() []string { return slices.Sorted(maps.Keys(r.byName)) }

// For returns the extractor for d: by vendor key, then connection platform, then by recognizing
// text.
func (r *Registry) For(d device.Device, text string) (baseline.Extractor, bool) {
	for _, key := range []string{d.Vendor, d.Platform} {
		key = strings.ToLower(key)
		if name, ok := r.aliases[key]; ok {
			x, ok := r.byName[name]
			return x, ok
		}
		if x, ok := r.byName[key]; ok {
			return x, true
		}
	}
	x, ok := r.byName[detect(text)]
	return x, ok
}

// detect recognizes a dialect from the first part of a configuration.
func detect(text string) string {
	head := "\n" + strings.TrimPrefix(text[:min(len(text), 64<<10)], "\ufeff")
	switch {
	case strings.Contains(head, "\n sysname ") || strings.Contains(head, "\nsysname "):
		return comware.Name
	case strings.Contains(head, "\nfeature ") && (strings.Contains(head, "!Command: show running-config") ||
		strings.Contains(head, "\nswitchname ") || strings.Contains(head, "\nversion ")):
		return nxos.Name
	case strings.Contains(head, "\nset deviceconfig "):
		return panos.Name
	case strings.Contains(head, "\n/c/sys"):
		return alteon.Name
	case strings.Contains(head, "show configuration running") || strings.Contains(head, "\nhostname \""):
		return hillstone.Name
	case strings.Contains(head, "\nhostname ") || strings.Contains(head, "\nline vty "):
		return ios.Name
	}
	return ""
}

// ConflictingDialect checks known inventory keys before applying vendor defaults. Use
// the same registry as the caller, including any explicit assessment aliases.
// An unknown key leaves the ordinary platform or text fallback available.
func (r *Registry) ConflictingDialect(d device.Device) bool {
	if d.Vendor == "" || d.Platform == "" {
		return false
	}
	vendor, knownVendor := r.For(device.Device{Vendor: d.Vendor}, "")
	platform, knownPlatform := r.For(device.Device{Platform: d.Platform}, "")
	return knownVendor && knownPlatform && vendor.Vendor() != platform.Vendor()
}
