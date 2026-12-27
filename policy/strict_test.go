package policy_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"

	"github.com/gatework/baseline/policy"
)

func TestPolicyRejectsEmptySelectors(t *testing.T) {
	t.Parallel()
	for _, field := range []string{
		"layers: [{name: lab, scope: %s, disable: ['*']}]",
		"layers: [{name: lab, except: %s, disable: ['*']}]",
		"waivers: [{id: lab, scope: %s, checks: ['*'], reason: lab, owner: ops, expires: 2099-01-01}]",
	} {
		for _, value := range []string{"null", "~", "[]", "[null]", "['']", "['   ']", "[',']", "['site=LAB', ' ']", "['site=LAB', null]"} {
			body := fmt.Sprintf(field, value)
			if _, err := policy.Decode([]byte(body)); !errors.Is(err, policy.ErrInvalid) {
				t.Errorf("unsafe selector %s accepted: %v", body, err)
			}
		}
	}
	p, err := policy.Decode([]byte("layers: [{name: all, disable: ['*']}]"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.Resolve(dev("lab", "tst", "access"), time.Time{}, known)
	if err != nil || len(r.EnabledBy) != len(known) {
		t.Fatalf("omitted scope should select all: %v, %v", r.EnabledBy, err)
	}
}

func TestPolicyStrictDocument(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		"", "null", "layers: []\n---\nunknown: true", "layers: []\n---\n",
		"vars: {x: {by: region, values: {lab: a, LAB: b}}}",
		"vars: {x: {by: region, values: {s: a, ſ: b}}}",
		"waivers: [{id: lab, checks: ['*'], reason: ' ', owner: ops, expires: 2099-01-01}]",
	} {
		if _, err := policy.Decode([]byte(body)); !errors.Is(err, policy.ErrInvalid) {
			t.Errorf("expected invalid policy for %q: %v", body, err)
		}
	}
	p, err := policy.Decode([]byte("layers: [{name: other, scope: [site=other], checks: {ntp.servers: {params: {mni: 2}}}}]"))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ValidateParameters([]assess.Meta{{ID: "ntp.servers", Params: []assess.Param{assess.Integer("min", 2)}}}); !errors.Is(err, policy.ErrInvalid) {
		t.Fatalf("unknown parameter on another site: %v", err)
	}
}

func TestPolicyLookup(t *testing.T) {
	t.Parallel()
	const source = `vars: {domain: {by: label.branch, values: {LAB: campus}%s}}
layers: [{name: all, checks: {nac.domain: {params: {domain: "${domain}"}}}}]`
	for _, tc := range []struct {
		branch, fallback, want string
		wantErr                bool
	}{
		{"lab", "", "campus", false},
		{"other", "", "", true},
		{"", "", "", true},
		{"", ", default: unknown", "unknown", false},
		{"other", ", default: ''", "", false},
	} {
		p, err := policy.Decode([]byte(fmt.Sprintf(source, tc.fallback)))
		if err != nil {
			t.Fatal(err)
		}
		d := dev("test", "lab", "sw")
		if tc.branch != "" {
			d.Labels["branch"] = tc.branch
		}
		r, err := p.Resolve(d, time.Time{}, known)
		if tc.wantErr {
			if !errors.Is(err, policy.ErrInvalid) {
				t.Fatalf("missing lookup key should fail: %v", err)
			}
			continue
		}
		if err != nil || r.Policy.Rules["nac.domain"].Params["domain"] != tc.want {
			t.Errorf("branch %q: got %v, %v", tc.branch, r.Policy, err)
		}
	}
}

func FuzzPolicy(f *testing.F) {
	for _, seed := range []string{doc, "layers: []", "layers: [{name: a, scope: [null]}]", "layers: []\n---\nbogus: true"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 16384 {
			return
		}
		p, err := policy.Decode(data)
		if err != nil || p.Validate(known) != nil {
			return
		}
		d := dev("LAB1-SW01", "lab", "access")
		first, err := p.Resolve(d, time.Time{}, known)
		if err != nil {
			return
		}
		a, err := json.Marshal(first)
		if err != nil {
			return
		}
		next, err := p.Resolve(d, time.Time{}, known)
		if err != nil {
			t.Fatal("second resolution failed")
		}
		b, err := json.Marshal(next)
		if err != nil || !bytes.Equal(a, b) {
			t.Fatal("effective policy changed between resolutions")
		}
	})
}

func TestPolicyTemplateSyntaxAppliesToAllLayers(t *testing.T) {
	t.Parallel()
	const source = "layers: [{name: hidden, scope: [site=other], checks: {ntp.servers: {params: {servers: ['%s']}}}}]"
	for _, ref := range []string{"${REGION}", "www.${region", "${}", "${label.}", "${label.1}", "${unknown}", "${${region}}"} {
		if _, err := policy.Decode([]byte(fmt.Sprintf(source, ref))); !errors.Is(err, policy.ErrInvalid) {
			t.Errorf("expected invalid reference %q: %v", ref, err)
		}
	}
}

func TestPolicyVariableContext(t *testing.T) {
	t.Parallel()
	const source = `vars: {peers: {by: site, default: [one.example, two.example]}}
layers: [{name: all, checks: {ntp.servers: {params: {servers: ['%s']}}}}]`
	for _, ref := range []string{"${region}", "prefix-${site}", "${label.region}", "ntp-${peers}"} {
		p, err := policy.Decode([]byte(fmt.Sprintf(source, ref)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Resolve(dev("test", " ", ""), time.Time{}, known); !errors.Is(err, policy.ErrInvalid) {
			t.Errorf("expected invalid expansion of %q: %v", ref, err)
		}
	}
	p, err := policy.Decode([]byte(fmt.Sprintf(source, "${peers}")))
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.Resolve(dev("test", "", ""), time.Time{}, known)
	if err != nil {
		t.Fatal(err)
	}
	servers, ok := r.Policy.Rules["ntp.servers"].Params["servers"].([]any)
	if !ok || len(servers) != 2 || servers[1] != "two.example" {
		t.Fatalf("whole reference lost fallback list: %v", servers)
	}
}
