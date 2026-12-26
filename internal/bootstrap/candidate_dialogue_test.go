package bootstrap

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/connectortest"
	"github.com/gatework/net-connector/vendors"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/credential"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/secret"
)

// Synthetic single-system listing. Confirm the actual owner/comment columns
// on each supported release before enabling writes at a site.
func TestPANSharedCandidateDialogue(t *testing.T) {
	ctx := t.Context()
	const (
		op      = "\r\nadmin@FW01> "
		cfg     = "\r\n[edit]\r\nadmin@FW01# "
		config  = "set deviceconfig system hostname FW01"
		edit    = "set deviceconfig system ntp-servers secondary-ntp-server ntp-server-address 198.51.100.12"
		version = "11.1.4"
	)
	// Create the nonce through the ordinary preflight path before building
	// the transcript. Replay only the preview against the actual connector.
	f := &lockFixture{}
	lock, err := preflightLocks(ctx, f, version)
	if err != nil {
		t.Fatal(err)
	}
	owner := "admin " + lock.token + op
	reply := connectortest.Reply
	script := []connectortest.Step{
		connectortest.Send(op),
		reply("set cli pager off\n", op),
		reply("show system info\n", "model: PA-000\r\nsw-version: "+version+"\r\nmulti-vsys: off"+op),
		reply("request config-lock add comment "+lock.token+"\n", op),
		reply("show config-locks\n", owner),
		reply("request commit-lock add comment "+lock.token+"\n", op),
		reply("show commit-locks\n", owner),
		reply("set cli config-output-format set\n", op),
		reply("show config diff\n", op),
		reply("configure\n", cfg),
		reply("show\n", config+cfg),
		reply("exit\n", op),
		reply("show config diff\n", op),
		reply("show config-locks\n", owner),
		reply("show commit-locks\n", owner),
		reply("configure\n", cfg),
		reply(edit+"\n", cfg),
		reply("commit\n", "Configuration committed successfully"+cfg),
		reply("exit\n", op),
		reply("show commit-locks\n", owner),
		reply("request commit-lock remove admin admin\n", op),
		reply("show commit-locks\n", op),
		reply("show config-locks\n", owner),
		reply("request config-lock remove\n", op),
		reply("show config-locks\n", op),
		connectortest.Hangup("exit\n"),
	}
	dialer, err := connector.NewDialer(connector.Options{
		Registry: vendors.Builtin(), Credentials: credential.Static{Username: "admin", Password: secret.New("fixture")},
		Transport: connectortest.NewDialer(t, script), Identity: connector.IdentityEnforce,
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	target := device.Device{ID: "fw1", Name: "FW01", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "palo_alto", Version: version}
	operation, closeErr := dialer.Open(ctx, target, func(ctx context.Context, s *connector.Session) error {
		if err := s.PreflightSharedLocks(ctx, f.planned); err != nil {
			return err
		}
		ns := nativeSession{Session: s, observed: evidence.DigestString(config), locks: []candidateLocks{lock}}
		ack, err := ns.Apply(ctx, change.Commands(edit))
		if err == nil && !ack.Committed {
			t.Error("missing shared commit evidence")
		}
		return err
	})
	if operation != nil || closeErr != nil {
		t.Fatal(operation, closeErr)
	}
}

// A failed second preview must invalidate a previously accepted preview
// and leave no way to take the first lock.
func TestPANPreflightRejectsControlBeforeFirstLock(t *testing.T) {
	const op = "\r\nadmin@FW01> "
	script := []connectortest.Step{
		connectortest.Send(op),
		connectortest.Reply("set cli pager off\n", op),
		connectortest.Hangup("exit\n"),
	}
	dial, err := connector.NewDialer(connector.Options{
		Registry: vendors.Builtin(), Credentials: credential.Static{Username: "admin", Password: secret.New("fixture")},
		Transport: connectortest.NewDialer(t, script), Identity: connector.IdentityEnforce, Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	target := device.Device{ID: "fw1", Name: "FW01", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "palo_alto", Version: "11.1.4"}
	opErr, closeErr := dial.Open(t.Context(), target, func(ctx context.Context, s *connector.Session) error {
		ns := nativeSession{Session: s}
		edit := change.Commands("set deviceconfig system hostname FW01")
		if err := ns.PreflightStages(ctx, [][]change.Command{edit}); err != nil {
			return err
		}
		if err := ns.PreflightStages(ctx, [][]change.Command{edit, change.Commands("commit")}); err == nil {
			t.Error("accepted raw candidate control")
		}
		if _, err := ns.Apply(ctx, edit); err == nil || len(ns.locks) != 0 {
			t.Error("retained lock preview after a failed preflight")
		}
		return nil
	})
	if opErr != nil || closeErr != nil {
		t.Fatal(opErr, closeErr)
	}
}
