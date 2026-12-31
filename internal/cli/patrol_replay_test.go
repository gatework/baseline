package cli

import (
	"database/sql"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/patrol"
	store "github.com/gatework/netops/v2/store/environment"
)

// The benchmark and validation use the same authenticated two-batch history.
// Only documentation addresses are used. IDs distinguish devices that share
// a synthetic address in separate inventory views.
func patrolHistory(tb testing.TB, n int) patrol.Query {
	tb.Helper()
	root := tb.TempDir()
	path, err := store.Path(root, "lab")
	if err != nil {
		tb.Fatal(err)
	}
	writer, err := store.OpenWriter(tb.Context(), path, "lab")
	if err != nil {
		tb.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	q := patrol.Query{Environment: "lab", Module: "baseline", Before: "first", After: "second", Now: now, Path: path, Review: true}
	q.Layout.Home = root
	for j, id := range []string{q.Before, q.After} {
		at := now.Add(time.Duration(j-2) * time.Minute)
		batch := store.Collection{Module: q.Module, ID: id, Started: at, Finished: at}
		for i := range n {
			host := fmt.Sprintf("leaf-%04d", i)
			d := device.Device{ID: host, Name: host, Platform: "h3c", Mgmt: netip.AddrFrom4([4]byte{192, 0, 2, byte(i%250 + 1)}), Labels: map[string]string{"view": fmt.Sprintf("campus-%d", i/250)}}
			o := capture.Output{CollectionID: id, Identity: cache.IdentityMatched, Command: "running-config", Raw: "sysname " + host + "\nntp-service enable\nreturn\n", RecordedAt: at}
			cmd := cache.CommandReceipt{CollectionID: id, Command: o.Command, Digest: o.Digest(), ObservedAt: at, Source: cache.SourceCollected, Identity: cache.IdentityMatched}
			dim := cache.DimensionReceipt{Identity: cache.IdentityMatched, Dimension: "configuration", Status: evidence.StatusComplete, ObservedAt: at, Source: cmd.Source, Commands: []cache.CommandReceipt{cmd}}
			r := cache.Receipt{Device: d, Source: cmd.Source, Stored: true, Identity: cache.IdentityMatched, Dimensions: []cache.DimensionReceipt{dim}}
			batch.Devices = append(batch.Devices, store.Member{Device: d, Capture: capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{o}}, Receipt: r})
		}
		if err := writer.Save(tb.Context(), batch); err != nil {
			tb.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		tb.Fatal(err)
	}
	return q
}

func TestPatrolReadView(t *testing.T) {
	t.Parallel()
	q := patrolHistory(t, 3)
	rep, err := ReadPatrol(t.Context(), q)
	if err != nil || rep.Checked < 3 || !rep.Comparable || rep.After != q.After || rep.Before != q.Before || rep.Source != "current_policy_replay" || rep.Coverage["verified"] == 0 {
		t.Fatalf("replay failed: err=%v, checked=%d before=%s after=%s source=%s gaps=%v coverage=%v", err, rep.Checked, rep.Before, rep.After, rep.Source, rep.Gaps, rep.Coverage)
	}
	q.After = "rotated"
	rep, err = ReadPatrol(t.Context(), q)
	if err != nil || rep.After != "" || rep.Comparable || len(rep.Items) != 0 || len(rep.Gaps) == 0 {
		t.Fatalf("unavailable batch substituted: %+v, err=%v", rep, err)
	}
}

// BenchmarkPatrolEvidenceReaders measures verified SQLite evidence access only,
// excluding rule interpretation, fixture generation and all network I/O.
func BenchmarkPatrolEvidenceReaders(b *testing.B) {
	const n = 1000
	q := patrolHistory(b, n)
	for _, name := range []string{"per_member", "pinned_view"} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				count := 0
				ref := store.CollectionRef{Environment: q.Environment, Module: q.Module}
				if name == "per_member" {
					for _, ref.ID = range []string{q.Before, q.After} {
						for offset := 0; ; offset += 100 {
							members, err := store.ListMembers(b.Context(), q.Path, ref, offset, 100)
							if err != nil {
								b.Fatal(err)
							}
							for _, member := range members {
								if _, err := store.PinnedMember(b.Context(), q.Path, ref, member.Key); err != nil {
									b.Fatal(err)
								}
								count++
							}
							if len(members) < 100 {
								break
							}
						}
					}
				} else {
					err := store.Read(b.Context(), q.Path, func(db *sql.DB) error {
						for _, ref.ID = range []string{q.Before, q.After} {
							keys, err := store.HandoffKeysInView(b.Context(), db, ref)
							if err != nil {
								return err
							}
							batch, err := store.OpenPinnedBatch(b.Context(), db, ref)
							if err != nil {
								return err
							}
							for _, key := range keys {
								if _, err := batch.Member(b.Context(), key); err != nil {
									_ = batch.Close()
									return err
								}
								count++
							}
							if err := batch.Close(); err != nil {
								return err
							}
						}
						return nil
					})
					if err != nil {
						b.Fatal(err)
					}
				}
				if count != 2*n {
					b.Fatal(count)
				}
			}
		})
	}
}
