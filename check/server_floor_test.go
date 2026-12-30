package check_test

import (
	"errors"
	"testing"

	"github.com/gatework/baseline/check"
)

func TestExclusiveMinimumResolved(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		id       string
		params   map[string]any
		conflict bool
	}{
		{"ntp.servers", map[string]any{"servers": []string{"192.0.2.1"}, "exclusive": true}, true},
		{"ntp.servers", map[string]any{"servers": []any{"192.0.2.1", "192.0.2.2"}, "min": float64(3), "exclusive": true}, true},
		{"ntp.servers", map[string]any{"servers": []string{"192.0.2.1", "192.0.2.2"}, "min": 3, "exclusive": false}, false},
		{"aaa.servers", map[string]any{"servers": []string{"192.0.2.1"}, "exclusive": true}, true},
		{"logging.hosts", map[string]any{"endpoints": []string{"192.0.2.1"}, "exclusive": true}, false},
		{"snmp.trap_hosts", map[string]any{"servers": []string{"192.0.2.1"}, "exclusive": true, "min": 2}, true},
		{"ntp.servers", map[string]any{"endpoints": []string{"192.0.2.1 vrf=a", "192.0.2.1 vrf=b"}, "exclusive": true}, false},
		{"ntp.servers", map[string]any{"endpoints": []string{"192.0.2.1 vrf=a", "192.0.2.1 vrf=b"}, "exclusive": true, "min": 3}, true},
	} {
		err := check.ValidateParams(tc.id, tc.params)
		if (err != nil) != tc.conflict || errors.Is(err, check.ErrServerMinimum) != tc.conflict {
			t.Errorf("unexpected result %s %v: %v", tc.id, tc.params, err)
		}
	}
	for _, params := range []map[string]any{
		{"servers": []string{"HOST", "host"}, "exclusive": true},
		{"endpoints": []string{"192.0.2.1", "192.0.2.1 port=123"}, "exclusive": true},
	} {
		if !errors.Is(check.ValidateParams("ntp.servers", params), check.ErrParam) {
			t.Errorf("duplicate accepted %v", params)
		}
	}
}
