package mgmt

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
	"slices"
	"strconv"

	"go4.org/netipx"

	"github.com/gatework/baseline/internal/token"
	"github.com/gatework/netops/parse"
)

// SourceSet evaluates a basic IPv4 ACL in first-match order. Unsupported
// clauses and ambiguous sequence order return the offending node.
func SourceSet(n *parse.Node, comware bool) (*netipx.IPSet, *parse.Node) {
	type rule struct {
		permit bool
		prefix netip.Prefix
	}
	var rules []rule
	last := -1
	for _, c := range n.Children {
		w := token.Split(c.Text)
		if len(c.Children) > 0 {
			return nil, c
		}
		if w.At(0) == "description" && comware {
			continue
		}
		var ok bool
		w, last, ok = aclSequence(w, last, comware)
		if !ok {
			return nil, c
		}
		if !comware && w.At(0) == "remark" {
			continue
		}
		action := w.At(0)
		prefix, ok := rulePrefix(w, comware)
		if !ok {
			return nil, c
		}
		rules = append(rules, rule{action == "permit", prefix})
	}
	var set netipx.IPSetBuilder
	for _, r := range slices.Backward(rules) {
		if r.permit {
			set.AddPrefix(r.prefix)
		} else {
			set.RemovePrefix(r.prefix)
		}
	}
	effective, err := set.IPSet()
	if err != nil {
		return nil, n
	}
	return effective, nil
}

func rulePrefix(w token.Words, comware bool) (netip.Prefix, bool) {
	// Comware logging records hits without changing the predicate.
	if comware && len(w) > 1 && w[len(w)-1] == "logging" {
		w = w[:len(w)-1]
	}
	action := w.At(0)
	if action != "permit" && action != "deny" {
		return netip.Prefix{}, false
	}
	w = w.From(1)
	if comware && w.At(0) == "source" {
		if len(w) < 2 {
			return netip.Prefix{}, false
		}
		w = w.From(1)
	} else if comware && len(w) > 0 {
		return netip.Prefix{}, false
	}
	return sourcePrefix(w, comware)
}

func sourcePrefix(w token.Words, comware bool) (netip.Prefix, bool) {
	// IOS log records matches without changing the source predicate.
	if !comware && len(w) > 1 && w[len(w)-1] == "log" {
		w = w[:len(w)-1]
	}
	if (comware && len(w) == 0) || (len(w) == 1 && w[0] == "any") {
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0), true
	}
	if !comware && len(w) == 2 && w[0] == "host" {
		w = w[1:]
	}
	addr, err := netip.ParseAddr(w.At(0))
	if err != nil || !addr.Is4() {
		return netip.Prefix{}, false
	}
	if len(w) == 1 && !comware {
		return netip.PrefixFrom(addr, 32), true
	}
	if comware && len(w) == 2 && w[1] == "0" {
		return netip.PrefixFrom(addr, 32), true
	}
	mask, err := netip.ParseAddr(w.At(1))
	if len(w) != 2 || err != nil || !mask.Is4() {
		return netip.Prefix{}, false
	}
	b := mask.As4()
	wild := binary.BigEndian.Uint32(b[:])
	if wild&(wild+1) != 0 {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, 32-bits.OnesCount32(wild)).Masked(), true
}

func aclSequence(w token.Words, last int, comware bool) (token.Words, int, bool) {
	if comware {
		if w.At(0) != "rule" {
			return nil, last, false
		}
		w = w.From(1)
	}
	seq, err := strconv.Atoi(w.At(0))
	if err != nil {
		return w, last, !comware
	}
	return w.From(1), seq, seq > last && seq >= 0
}
