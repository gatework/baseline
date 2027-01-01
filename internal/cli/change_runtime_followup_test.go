package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/operator/replay"
)

func clockPairFixture(t *testing.T) clockFixture {
	t.Helper()
	f := newBoundFixture(t)
	f.OperatorEnvironment = ""
	f.Environ["GATEWORK_ENVIRONMENT"] = "lab"
	devices := "devices:\n  - {id: a, name: leaf, platform: h3c, mgmt: 192.0.2.1}\n  - {id: b, name: core, platform: h3c, mgmt: 192.0.2.2}\n"
	if err := os.WriteFile(f.profile.Inventory, []byte(devices), 0600); err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.ReadFile(t.Context(), f.profile.Inventory)
	if err != nil {
		t.Fatal(err)
	}
	f.inv = inv
	if err := os.WriteFile(filepath.Join(f.Environ["GATEWORK_CONFIG_HOME"], "baseline.yml"), []byte(timeRepairPolicy), 0600); err != nil {
		t.Fatal(err)
	}
	pair := saveShiftPair(t, f, "pair", time.Now().UTC().Add(-time.Minute), strings.Replace(timeRepairConfig, "core", "leaf", 1), timeRepairConfig)
	if code, raw := f.command(t, "check", "--offline", "--snapshot", pair.ID, "--check", "ntp.servers", "--save", "shift"); code != ExitOK {
		t.Fatalf("save: %d %.400s", code, raw)
	}
	code, raw := f.command(t, "issues", "repair-preview", "--from", "shift", "--group", "rule=ntp.servers")
	var doc struct{ Result RepairBatch }
	if code != ExitOK || json.Unmarshal(raw, &doc) != nil || doc.Result.Ready != 2 || doc.Result.ScopeDigest == "" {
		t.Fatalf("NTP group: %d %.900s", code, raw)
	}
	return registerClockFixture(t, f, doc.Result.ScopeDigest, doc.Result.Required)
}

func TestClockDeviceChoiceKeepsExplicitPair(t *testing.T) {
	t.Parallel()
	f := clockPairFixture(t)
	f.InspectClock = matchedClock
	at := f.verify(t).RecordedAt
	f.publish(t, "cfg", f.good, at.Add(time.Microsecond))
	f.publish(t, "good", "", at.Add(2*time.Microsecond))
	f.Environ["GATEWORK_ENVIRONMENT"] = "other"
	args := []string{"change", "--verify-runtime", f.registration.Run, "--environment", "lab", "--offline", "--configuration-id", "cfg", "--runtime-id", "missing"}
	choices := f.followText(t, ExitIncomplete, args...)
	key := cache.DeviceKey(f.device, "")
	want := clockCommand("lab", f.registration.Run, key, "cfg", "missing")
	if !strings.Contains(choices, want) || strings.Count(choices, "--runtime-id missing") != 2 {
		t.Fatalf("device choice changed the requested pair: %s", choices)
	}
	code, raw := f.command(t, args...)
	var machine struct {
		Result struct {
			Devices []map[string]string `json:"devices"`
		}
	}
	if code != ExitIncomplete || json.Unmarshal(raw, &machine) != nil || len(machine.Result.Devices) != 2 || bytes.Contains(raw, []byte("missing")) {
		t.Fatalf("terminal hints leaked to JSON: %d %.500s", code, raw)
	}
	for _, row := range machine.Result.Devices {
		if len(row) != 2 || row["device"] == "" || row["device_key"] == "" {
			t.Fatalf("unexpected device fields: %v", row)
		}
	}
	// A different eligible pair must never replace the one requested.
	command := strings.Fields(strings.TrimPrefix(want, "netops baseline "))
	code, raw = f.command(t, command...)
	var doc struct{ Result clockOutcome }
	if code != ExitIncomplete || json.Unmarshal(raw, &doc) != nil || doc.Result.Reason != "member_unavailable" || doc.Result.Receipt != "" {
		t.Fatalf("unrequested receipt: %d %.450s", code, raw)
	}
	if retry := f.followText(t, ExitIncomplete, command...); !strings.Contains(retry, want) {
		t.Fatalf("retry lost explicit pair: %s", retry)
	}
	command[len(command)-1] = "good"
	text := f.followText(t, ExitOK, command...)
	if !strings.Contains(text, showChangeCommand("lab", f.registration.Run)) {
		t.Fatalf("no way back to remaining devices: %s", text)
	}
	left := f.followText(t, ExitIncomplete, args...)
	if strings.Contains(left, want) || !strings.Contains(left, progressLabels["verified"]) || strings.Count(left, "--verify-runtime") != 1 {
		t.Fatalf("unexpected repeated choice: %s", left)
	}
}

func TestClockMissingAndAmbiguousFollowup(t *testing.T) {
	t.Parallel()
	f := newClockFixture(t)
	at := f.verify(t).RecordedAt
	calls := 0
	f.InspectClock = func(ctx context.Context, cfg, run replay.Request) (string, string, string, error) {
		calls++
		return matchedClock(ctx, cfg, run)
	}
	f.Environ["GATEWORK_ENVIRONMENT"] = "other"
	key := cache.DeviceKey(f.device, "")
	reg := f.registration.Run
	shown := f.followText(t, ExitOK, "change", "--show", reg, "--environment", "lab")
	retry := clockCommand("lab", reg, key, "", "")
	if !strings.Contains(shown, retry) {
		t.Fatalf("missing handoff: %s", shown)
	}
	args := strings.Fields(strings.TrimPrefix(retry, "netops baseline "))
	missing := func(operation, dimension string) {
		t.Helper()
		text := f.followText(t, ExitIncomplete, args...)
		if !strings.Contains(text, "netops evidence "+operation+".current --environment lab --device-key "+key+" --dimension "+dimension) || !strings.Contains(text, retry) {
			t.Fatalf("missing scoped diagnostic or retry: %s", text)
		}
	}
	missing("baseline", "configuration")
	f.publish(t, "cfg", f.good, at.Add(time.Microsecond))
	missing("swtele", "ntp")
	f.publish(t, "ntp1", "", at.Add(2*time.Microsecond))
	f.publish(t, "ntp2", "", at.Add(3*time.Microsecond))
	pairs := f.followText(t, ExitIncomplete, args...)
	for _, run := range []string{"ntp1", "ntp2"} {
		inspect := "netops clock-check --environment lab --device-key " + key + " --configuration-id cfg --runtime-id " + run
		save := clockCommand("lab", reg, key, "cfg", run)
		if !strings.Contains(pairs, inspect) || !strings.Contains(pairs, save) || strings.Index(pairs, inspect) > strings.Index(pairs, save) {
			t.Fatalf("missing separate read and acceptance: %s", pairs)
		}
	}
	if calls != 0 || strings.Contains(pairs, "--current") || strings.Contains(pairs, "--live") {
		t.Fatalf("implicit selection or collection: %s", pairs)
	}
}
