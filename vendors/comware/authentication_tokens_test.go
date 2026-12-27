package comware_test

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/baseline"
	"github.com/gatework/netops/v2/evidence"
)

func TestWLANAuthSyntaxKeepsNACProof(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile("../../testdata/comware-wlan.txt")
	if err != nil {
		t.Fatal(err)
	}
	base := extract(t, string(body))
	want := base.Posture.NAC.DomainBindings()
	for _, sep := range []string{"  ", "\t", " \t "} {
		text := strings.NewReplacer("client-security authentication-mode ", "client-security"+sep+"authentication-mode"+sep, "mac-authentication domain ", "mac-authentication"+sep+"domain"+sep).Replace(string(body))
		ex := extract(t, text)
		if !ex.Coverage.Status(baseline.FacetNAC).Complete() || len(want) != 2 || !slices.Equal(want, ex.Posture.NAC.DomainBindings()) {
			t.Fatalf("NAC binding lost for %q", sep)
		}
	}
	for _, bad := range []string{"client-security  authentication-mode", "client-security authentication-mode unknown", "client-security authentication-mode mac\n client-security authentication-mode dot1x"} {
		ex := extract(t, strings.Replace(string(body), "client-security authentication-mode mac", bad, 1))
		if ex.Coverage.Status(baseline.FacetNAC) != evidence.StatusPartial || len(ex.Posture.NAC.Bindings) != 0 {
			t.Fatal("invalid field became NAC proof")
		}
	}
}
