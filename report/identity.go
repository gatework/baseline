package report

import (
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
)

// ObjectID binds the stable subject to a particular inventory member and environment.
func ObjectID(env, key, object string) string {
	return string(evidence.NewHasher("baseline/object/v1").
		String("environment", env).
		String("device", key).
		String("subject", object).Sum())
}

// FindingID identifies one deviation across observations. A line, a caption and
// the value of a credential are deliberately not part of the identity.
func FindingID(object string, rule assess.RuleID, part Deviation) string {
	return string(evidence.NewHasher("baseline/finding/v1").
		String("object", object).
		String("rule", string(rule)).
		String("deviation", part.Deviation).
		String("endpoint", part.Endpoint).
		String("binding", part.Binding).
		String("port", part.Port).Sum())
}
