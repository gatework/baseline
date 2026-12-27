package bootstrap_test

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/connectortest"
	"github.com/gatework/net-connector/driver"
	"github.com/gatework/net-connector/vendors"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/credential"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/secret"
	"github.com/gatework/netops/v2/store/snapshot"
)

var _ ops.ConfigCapturer = (*connector.Session)(nil)

func TestCollectTruncatedKeepsVerifiedRuntime(t *testing.T) {
	const cmd = "show running-config"
	script := func(body string) []connectortest.Step {
		return []connectortest.Step{
			connectortest.Send("\r\nsw1#"),
			connectortest.Reply("terminal length 0\n", "terminal length 0\r\nsw1#"),
			connectortest.Reply("terminal width 511\n", "terminal width 511\r\nsw1#"),
			connectortest.Reply(cmd+"\n", cmd+"\r\nBuilding configuration...\r\n\r\nCurrent configuration : 1200 bytes\r\n!\r\nhostname sw1\r\n!\r\n"+body+"\r\nsw1#"),
			connectortest.Hangup("exit\n"),
		}
	}
	verifyTruncatedCollection(t, "cisco_ios", cmd, driver.ErrIncomplete, script("interface Gi0/1\r\nend"), script("interface Gi0/2"))
}

func TestPANOSCollectTruncatedKeepsVerifiedRuntime(t *testing.T) {
	script := func(text string) []connectortest.Step {
		return []connectortest.Step{
			connectortest.Send("admin@fw> "),
			connectortest.Reply("set cli pager off\n", "set cli pager off\r\n\r\nadmin@fw> "),
			connectortest.Reply("set cli config-output-format set\n", "set cli config-output-format set\r\n\r\nadmin@fw> "),
			connectortest.Reply("show config diff\n", "show config diff\r\n\r\nadmin@fw> "),
			connectortest.Reply("configure\n", "configure\r\nEntering configuration mode\r\n[edit]\r\nadmin@fw# "),
			connectortest.Reply("show\n", "show\r\n"+text+"\r\n[edit]\r\nadmin@fw# "),
			connectortest.Reply("exit\n", "exit\r\nExiting configuration mode\r\nadmin@fw> "),
			connectortest.Reply("show config diff\n", "show config diff\r\n\r\nadmin@fw> "),
			connectortest.Hangup("exit\n"),
		}
	}
	verifyTruncatedCollection(t, "palo_alto", "show", driver.ErrUnsupported, script("set deviceconfig system hostname fw"), script("set deviceconfig system login-banner \"partial"))
}

func verifyTruncatedCollection(t *testing.T, platform, cmd string, cause error, scripts ...[]connectortest.Step) {
	t.Helper()
	dialer, err := connector.NewDialer(connector.Options{
		Registry: vendors.Builtin(), Credentials: credential.Static{Username: "test", Password: secret.New("fixture")},
		Transport: connectortest.NewDialer(t, scripts...),
		Timeout:   2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	name := "sw1"
	if platform == "palo_alto" {
		name = "fw"
	}
	d := device.Device{ID: "d1", Name: name, Mgmt: netip.MustParseAddr("192.0.2.10"), Platform: platform}.Normalize()
	profile := nboot.Environment{Inventory: filepath.Join(root, "devices.yml"), CacheDir: root, ConfigTTL: time.Hour}
	body := fmt.Sprintf("devices: [{id: %s, name: %s, mgmt: %s, platform: %s}]\n", d.ID, d.Name, d.Mgmt, d.Platform)
	if err := os.WriteFile(profile.Inventory, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := collection.OpenConfigurationsWithOptions(t.Context(), nboot.Env{Home: root}, profile, dialer.Port(), collection.RequireIdentity())
	if err != nil {
		t.Fatal(err)
	}
	good, err := c.Collect(t.Context(), d, nil)
	if err != nil {
		t.Fatalf("initial verified collection: %v", err)
	}
	old, ok := good.Answer(cmd)
	if !ok {
		t.Fatal("first collection returned no successful output")
	}
	verified, err := c.Read(t.Context(), d, cache.ModeOffline)
	if err != nil || verified.Text == "" || !verified.Reusable(time.Now(), time.Hour) {
		t.Fatalf("verified configuration archive: %v", err)
	}
	fresh, err := c.Collect(t.Context(), d, nil)
	if failure.Primary(err) != failure.CodeIncomplete || !errors.Is(err, cause) {
		t.Fatalf("second acquisition: %v", err)
	}
	partial, ok := fresh.Output(cmd)
	if !ok {
		t.Fatal("second collection failed to report command")
	}
	st, err := snapshot.OpenDevice(root, d)
	if err != nil {
		t.Fatal(err)
	}
	got, found, err := st.LoadCommands(t.Context(), d.Mgmt, []string{cmd})
	if err != nil || !found {
		t.Fatalf("selected disk read found=%t err=%v", found, err)
	}
	onDisk, success := got.Answer(cmd)
	archived, err := c.Read(t.Context(), d, cache.ModeOffline)
	if err != nil || verified.Digest != archived.Digest {
		t.Fatalf("configuration archive changed after bad acquisition: %v", err)
	}
	offline, err := ops.Refresh(t.Context(), ops.RefreshRequest{
		Devices: []device.Device{d}, Probes: ops.ProbeTable{"configuration": cmd}, Dimensions: []evidence.Dimension{"configuration"},
		Snapshots: snapshot.NewFleet(root, c.Inventory()), Policy: cache.Policy{Mode: cache.ModeOffline, DefaultTTL: time.Hour},
	})
	if err != nil || len(offline.Captures) != 1 || len(offline.Receipts) != 1 {
		t.Fatalf("offline selected runtime evidence: %v", err)
	}
	selected, reusable := offline.Captures[0].Answer(cmd)
	if partial.OK() || !success || onDisk.Digest() != old.Digest() || !reusable || selected.Digest() != old.Digest() {
		t.Fatal("truncated collection must report command failure and preserve the prior verified output")
	}
}
