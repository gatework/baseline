package deploy

import (
	"errors"
	"regexp"
	"strings"
	"testing"
)

func TestProbeResponse(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, phase, body string
		positive, unsaved bool
	}{
		{"positive", "persisted", `{"ok":true}`, true, false},
		{"positive business", "verify", " { \"ok\" : true }\n", true, false},
		{"known mismatch", "persisted", `{"ok":false,"persisted":false}`, false, true},
		{"alternate order", "persisted", `{"persisted": false, "ok":false}`, false, true},
		{"unqualified negative", "persisted", `{"ok":false}`, false, false},
		{"wrong phase", "save_owned", `{"ok":false,"persisted":false}`, false, false},
		{"contradiction", "persisted", `{"ok":true,"persisted":false}`, false, false},
		{"duplicate", "verify", `{"ok":false,"ok":true}`, false, false},
		{"case alias", "verify", `{"ok":false,"OK":true}`, false, false},
		{"duplicate persistence", "persisted", `{"ok":false,"persisted":true,"persisted":false}`, false, false},
		{"unknown key", "persisted", `{"ok":true,"ignored":true}`, false, false},
		{"multiple", "verify", `{"ok":true}{}`, false, false},
		{"truncated", "verify", `{"ok":true`, false, false},
		{"oversized", "persisted", `{"ok":true}` + strings.Repeat(" ", maxProbeResponse), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := probeResponse(tc.phase, []byte(tc.body))
			if (err == nil) != tc.positive || errors.Is(err, ErrNotPersisted) != tc.unsaved {
				t.Fatalf("unexpected decision for %s: %v", tc.name, err)
			}
		})
	}
}

func FuzzProbeResponse(f *testing.F) {
	for _, seed := range []string{
		`{"ok":true}`, `{"ok":true}{}`, `{"ok":false}`, `{"ok":false,"persisted":false}`,
		`{"persisted":false,"ok":false}`, `{"ok":false,"ok":true}`, `{"ok":false,"OK":true}`, "",
	} {
		f.Add(seed)
	}
	// Independently specify the two accepted proofs without a JSON decoder.
	positive := regexp.MustCompile(`^\s*\{\s*"ok"\s*:\s*true\s*\}\s*$`)
	unsaved := regexp.MustCompile(`^\s*\{\s*("ok"\s*:\s*false\s*,\s*"persisted"|"persisted"\s*:\s*false\s*,\s*"ok")\s*:\s*false\s*\}\s*$`)
	f.Fuzz(func(t *testing.T, body string) {
		for _, phase := range []string{"persisted", "verify"} {
			err := probeResponse(phase, []byte(body))
			bounded := len(body) <= maxProbeResponse && !strings.ContainsRune(body, '\f')
			if (err == nil) != (bounded && positive.MatchString(body)) ||
				errors.Is(err, ErrNotPersisted) != (bounded && phase == "persisted" && unsaved.MatchString(body)) {
				t.Fatal("unexpected verification decision")
			}
		}
	})
}
