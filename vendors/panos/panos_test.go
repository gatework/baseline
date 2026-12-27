package panos_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/vendors/panos"
)

func TestExtractor_Extract(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile("../../testdata/backup/LAB2-FW01-192.0.2.31.txt")
	if err != nil {
		t.Fatal(err)
	}
	x := panos.New()
	doc, err := config.Parse(t.Context(), string(body), x.Dialect(), parse.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	ex, err := x.Extract(t.Context(), device.Device{ID: "fw1"}, doc)
	if err != nil {
		t.Fatal(err)
	}
	p := ex.Posture
	set, _ := p.AAA.Management("")
	tests := []struct {
		name string
		got  any
		want any
	}{
		{"login", set.Login.String(), "tacacs:AAA > local"},
		{"ntp ranks", p.Time.NTP[1].Rank, baseline.RankSecondary},
		{"timezone", p.Time.Timezone.Offset, 8 * time.Hour},
		{"http enabled", p.Services.HTTP.State, baseline.StateEnabled},
		{"telnet disabled", p.Services.Telnet.State, baseline.StateDisabled},
		{"ssh acl", p.Services.SSH.ACL, "permitted-ip"},
		{"community acl", p.SNMP.Communities[0].ACL, "permitted-ip"},
		{"syslog", strings.Join(baseline.Hosts(p.Logging.Hosts), ","), "198.51.100.20"},
		{"line unsupported", ex.Coverage.Status(baseline.FacetLine), evidence.StatusUnsupported},
		{"nac unsupported", ex.Coverage.Status(baseline.FacetNAC), evidence.StatusUnsupported},
		{"secrets masked", strings.Contains(strings.Join(doc.Masked(), "\n"), "EXAMPLEONLY"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.got != tt.want {
				t.Errorf("got %v, want %v", tt.got, tt.want)
			}
		})
	}
}

func TestNamedSyslogAttributes(t *testing.T) {
	const first = "set shared log-settings syslog FIRST server RX "
	const second = "set shared log-settings syslog SECOND server RX "
	base := first + "port 5514\n" + second + "server 192.0.2.22\n" + first + "server 192.0.2.21\n" + second + "transport UDP\n"
	for _, tc := range []struct {
		name, suffix string
		complete     bool
	}{
		{"ordered attributes", "", true}, {"repeated port", first + "port 5514", true},
		{"conflicting port", first + "port 5515", false}, {"invalid port", second + "port 65536", false},
		{"missing address", "set shared log-settings syslog THIRD server RX port 5516", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := panos.New()
			doc, err := config.Parse(t.Context(), base+tc.suffix, x.Dialect(), parse.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			ex, err := x.Extract(t.Context(), device.Device{ID: "fw"}, doc)
			if err != nil {
				t.Fatal(err)
			}
			hosts := ex.Posture.Logging.Hosts
			if len(hosts) != 2 || hosts[0].Host != "192.0.2.22" || hosts[0].Line != 2 || hosts[1].Host != "192.0.2.21" || hosts[1].Line != 3 || hosts[1].PortLine != 1 || hosts[1].Port != 5514 || ex.Coverage.Complete(baseline.FacetLogging) != tc.complete {
				t.Fatalf("unexpected receiver attribution: %+v coverage %v", hosts, ex.Coverage)
			}
		})
	}
}

func FuzzExtract(f *testing.F) {
	f.Add("set deviceconfig system permitted-ip [ 192.0.2.1 198.51.100.0/24 ]")
	f.Add("")
	x := panos.New()
	dialect := x.Dialect()
	f.Fuzz(func(t *testing.T, text string) {
		doc, err := config.Parse(t.Context(), text, dialect, parse.Limits{})
		if err != nil {
			t.Skip()
		}
		ex, err := x.Extract(t.Context(), device.Device{ID: "lab"}, doc)
		if err != nil || ex.Posture == nil || !ex.Coverage.Complete(baseline.DialectFacet(x.Vendor())) {
			t.Fatalf("invalid extraction: %v", err)
		}
	})
}
