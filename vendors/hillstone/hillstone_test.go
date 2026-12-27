package hillstone_test

import (
	"strings"
	"testing"

	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/baseline"
	"github.com/gatework/baseline/vendors/hillstone"
)

const sample = `show configuration running
# global configuration version: 1
hostname "fw1"
aaa-server "tacacs" type tacacs+
  host 198.51.100.1 vrouter "mgt-vr"
  backup1 198.51.100.2 vrouter "mgt-vr"
  secret EXAMPLEONLY
exit
admin authorization-mode aaa-server "tacacs"
admin host any telnet
admin host 198.51.100.0/24 ssh
admin user "ops"
  password EXAMPLEONLY
  role "admin"
  access ssh
exit
interface MGT0 local
  manage ssh
  manage telnet
exit
logging syslog "198.51.100.20" vrouter "mgt-vr" udp 5145 type event
ntp enable
ntp server "198.51.100.10" vrouter "mgt-vr" source MGT0 prefer
clock zone china
snmp-server manager
snmp-server host 198.51.100.30 version 2c community EXAMPLEONLY ro
End
`

func TestExtractor_Extract(t *testing.T) {
	t.Parallel()
	x := hillstone.New()
	doc, err := config.Parse(t.Context(), sample, x.Dialect(), parse.Limits{})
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
		{"login", set.Login.String(), "tacacs:tacacs > local"},
		{"backup1 is secondary", p.AAA.Groups[0].Servers[1].Rank, baseline.RankSecondary},
		{"telnet managed", p.Services.Telnet.State, baseline.StateEnabled},
		{"telnet from any", p.Services.Telnet.ACL, ""},
		{"ssh restricted", p.Services.SSH.ACL, "admin-host"},
		{"community acl", p.SNMP.Communities[0].ACL, "snmp-manager"},
		{"timezone", p.Time.Timezone.Set, true},
		{"no secret in mask", strings.Contains(strings.Join(doc.Masked(), "\n"), "EXAMPLEONLY"), false},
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

func TestAdminHostSSHSource(t *testing.T) {
	t.Parallel()
	const grant = "admin host 198.51.100.0/24 ssh"
	for _, tt := range []struct {
		name, grants string
		mode         baseline.AccessMode
		complete     bool
	}{
		{"any overrides subnet", grant + "\nadmin host any ssh", baseline.AccessUnrestricted, true},
		{"address range", "admin host range 192.0.2.1 192.0.2.15 ssh", baseline.AccessRestricted, true},
		{"unknown source", "admin host undecoded ssh", baseline.AccessUnknown, false},
		{"missing evidence", "", baseline.AccessUnknown, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			x := hillstone.New()
			doc, err := config.Parse(t.Context(), strings.Replace(sample, grant, tt.grants, 1), x.Dialect(), parse.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			ex, err := x.Extract(t.Context(), device.Device{ID: "fw"}, doc)
			if err != nil {
				t.Fatal(err)
			}
			s := ex.Posture.Services.SSH
			if ex.Posture.SSHAccess() != tt.mode || ex.Coverage.Status(baseline.FacetSSHAccess).Complete() != tt.complete {
				t.Fatalf("SSH %+v, coverage %s", s, ex.Coverage.Status(baseline.FacetSSHAccess))
			}
			if tt.complete {
				line, ok := doc.Content().Line(s.AccessLine)
				if !ok || !strings.HasPrefix(line.Text, "admin host ") || s.Line == s.AccessLine {
					t.Fatalf("wrong source grant evidence at line %d", s.AccessLine)
				}
			}
		})
	}
}

func FuzzExtract(f *testing.F) {
	f.Add(sample)
	f.Add("")
	x := hillstone.New()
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
