package bootstrap

import (
	"sync"

	"github.com/gatework/baseline/policy"
	"github.com/gatework/netops/v2/evidence"
)

var publicRules = sync.OnceValues(func() (map[string]bool, error) {
	catalog, err := Catalog(&policy.Policy{})
	if err != nil {
		return nil, err
	}
	ids := map[string]bool{}
	for _, id := range catalog.IDs() {
		ids[string(id)] = true
	}
	return ids, nil
})

// PublicRule preserves built-in rule identities without disclosing user-defined names.
func PublicRule(id string) (string, error) {
	public, err := publicRules()
	if err != nil {
		return "", err
	}
	if id != "" && !public[id] {
		return "custom", nil
	}
	return id, nil
}

// PrivateRulePrefix identifies stable opaque selectors for local rule names.
const PrivateRulePrefix = "custom."

// ExportedRule returns a built-in ID or a stable opaque selector.
// Rule identity survives definition changes. The definition digest does not.
func ExportedRule(id string) (string, error) {
	name, err := PublicRule(id)
	if err != nil || name != "custom" {
		return name, err
	}
	return PrivateRulePrefix + string(evidence.NewHasher("baseline/rule/v1").String("id", id).Sum()), nil
}
