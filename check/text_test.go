package check_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/assess"
	textrule "github.com/gatework/netops/v2/baseline"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/netops/v2/secret"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/check"
)

func TestTextEvidenceNeverIncludesUnrecognizedValues(t *testing.T) {
	t.Parallel()
	const marker = "fixture-credential"
	const text = "unrecognized " + marker + "\n opaque " + marker + "\ninterface GigabitEthernet1/0/1\n opaque " + marker + "\n"
	doc, err := config.Parse(t.Context(), text, profiles.Cisco(), parse.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	p := &baseline.Posture{
		Device: device.Device{ID: "lab"}, Config: doc,
		Interfaces: []baseline.Interface{{Name: "GigabitEthernet1/0/1", Line: 3}},
	}
	r := textrule.Rule{
		ID: "sample", Title: "lab", Section: []string{"^(unrecognized|interface) "},
		Require: []string{"^required " + marker}, Forbid: []string{"^opaque "},
	}
	rules, err := check.Text("ios", []textrule.Rule{r})
	if err != nil {
		t.Fatal(err)
	}
	// Changing the caller's rule after construction must not affect matching.
	r.Forbid[0] = "changed"
	cat, err := assess.NewCatalog(rules...)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := assess.NewEngine(cat, assess.Policy{}, assess.Options{})
	if err != nil {
		t.Fatal(err)
	}
	result, err := engine.Run(t.Context(), p, baseline.NewTally("lab", "ios").Result(p).Coverage)
	findings := result.Findings
	if err != nil || len(findings) != 4 {
		t.Fatalf("findings=%d err=%v", len(findings), err)
	}
	body, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), marker) {
		t.Fatal("custom text rule exposed its configuration or pattern")
	}
	var interfaces int
	for _, f := range findings {
		if f.Subject.Key() == "interface GigabitEthernet1/0/1" {
			interfaces++
		}
		if len(f.Evidence) != 1 || f.Evidence[0].Line == 0 || f.Evidence[0].Digest != doc.RawDigest() {
			t.Fatal("missing evidence line or digest")
		}
		if f.Actual != secret.Mask && f.Expected != "#1" {
			t.Fatal("missing safe indication of triggered match")
		}
	}
	if interfaces != 2 {
		t.Fatal("lost known interface identity")
	}
}

func TestTextRejectsInvalidPatternsWithoutEcho(t *testing.T) {
	t.Parallel()
	_, err := check.Text("ios", []textrule.Rule{{ID: "invalid", Require: []string{"fixture-credential["}}})
	if err == nil || strings.Contains(err.Error(), "fixture-credential") {
		t.Fatal("unsafe or absent validation error")
	}
}
