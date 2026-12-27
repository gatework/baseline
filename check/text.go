package check

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	netdevice "github.com/gatework/netops/v2/device"

	"github.com/gatework/netops/v2/assess"
	textrule "github.com/gatework/netops/v2/baseline"
	"github.com/gatework/netops/v2/drift"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/secret"

	"github.com/gatework/baseline"
)

var slugPattern = regexp.MustCompile(`[^a-z0-9_]+`)

// TextPrefix starts the ID of every text rule check.
const TextPrefix = "text."

// Text turns compiled netops text rules (required and forbidden commands
// within matching blocks) into checks of one dialect. Each check has ID
// "text.<dialect>.<rule id>" and requires the dialect facet, so it runs
// only on that dialect's devices.
func Text(dialect string, rules []textrule.Rule) ([]Rule, error) {
	out := make([]Rule, 0, len(rules))
	for _, r := range rules {
		profile, err := textrule.Compile(textrule.Spec{Default: textrule.Layer{Rules: []textrule.Rule{r}}})
		if err != nil {
			return nil, fmt.Errorf("%w: cannot compile text rules for %s", ErrParam, dialect)
		}
		resolved, err := profile.Resolve(netdevice.Device{})
		if err != nil {
			return nil, fmt.Errorf("%w: cannot resolve text rules for %s", ErrParam, dialect)
		}
		sev := assess.SeverityMedium
		if r.Severity != "" {
			s, err := assess.ParseSeverity(r.Severity)
			if err != nil {
				return nil, fmt.Errorf("check: text rule %s: %w", r.ID, err)
			}
			sev = s
		}
		id := assess.RuleID(TextPrefix + slug(dialect) + "." + slug(r.ID))
		m := meta(id, fmt.Sprintf(textRuleTitle, r.Title), sev, assess.CategoryCompliance,
			facets(baseline.DialectFacet(dialect)))

		required := resolved.Rules()[0].Require
		rule := assess.Check(m, func(in Input) []assess.Finding { return textFindings(in.Model, resolved, required) })
		digest := evidence.NewHasher("baseline/text-rule/v1").Strings("section", r.Section).Strings("require", r.Require).Strings("forbid", r.Forbid).Sum()
		out = append(out, textRule{rule, digest})
	}
	return out, nil
}

func textFindings(p *baseline.Posture, resolved textrule.Resolved, required []string) []assess.Finding {
	if p.Config == nil {
		return nil
	}

	violations := resolved.CheckConfig(p.Config)
	var out []assess.Finding
	var known map[string]bool
	for _, v := range violations {
		sub := device(p)
		for _, b := range v.Block {
			if known == nil {
				known = knownBlocks(p)
			}
			if !known[b] {
				b = secret.Mask + "-" + itoa(v.Line)
			}
			sub = sub.Child("block", b)
		}
		var f assess.Finding
		if v.Kind == drift.KindMissing {
			// A custom pattern can itself contain credentials. Refer to it
			// by position in the reviewed rule, never by its literal value.
			pattern := "#" + itoa(slices.Index(required, v.Pattern)+1)
			f = found(p, sub, v.Line, fixInterface, textMissing, pattern)
			f.Expected = pattern
		} else {
			f = found(p, sub, v.Line, fixInterface, textForbidden)
			// Arbitrary text rules can match unknown syntax which a dialect
			// cannot reliably mask. Evidence already identifies the exact line.
			f.Actual = secret.Mask
		}
		f.Remediation = nil
		f.Fields = []evidence.Field{{Key: "kind", Value: string(v.Kind)}}
		out = append(out, f)
	}
	return out
}

// Only block identities already recognized by the extractor may be used
// for later subject matching. Unknown paths are unsafe to render.
func knownBlocks(p *baseline.Posture) map[string]bool {
	known := make(map[string]bool)
	d := p.Config.Dialect()
	for _, port := range p.Interfaces {
		if l, ok := p.Config.Content().Line(port.Line); ok {
			header := strings.TrimSpace(l.Text)
			words := strings.Fields(header)
			if len(words) == 2 && words[1] == port.Name && !d.SensitiveLine(header) {
				known[header] = true
			}
		}
	}
	return known
}

func slug(s string) string {
	s = slugPattern.ReplaceAllString(strings.ToLower(s), "_")
	return strings.Trim(s, "_")
}

type textRule struct {
	Rule
	digest evidence.Digest
}

func (r textRule) DefinitionDigest() evidence.Digest { return r.digest }
