package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/netops/v2/assess"
)

func TestComparisonAgainstCLI(t *testing.T) {
	t.Parallel()
	f := newBoundFixture(t)
	f.OperatorEnvironment = ""
	f.Environ["GATEWORK_ENVIRONMENT"] = "lab"
	at := time.Now().UTC().Add(-2 * time.Hour)
	saveShiftPair(t, f, "morning", at, "version 10.4\nhostname leaf\nclock timezone UTC 0 0\n", verifyBad)
	saveShiftPair(t, f, "evening", at.Add(time.Hour), "version 10.4\nhostname leaf\nclock timezone CST 8 0\n", verifyBad)
	h := bootstrap.History{Environment: "lab", Members: f.inv, Snapshots: f.profile.Storage().Snapshots}
	refs := map[string]string{}
	for _, row := range catalogForTest(t, f, ExitOK).Rows {
		refs[row.Name] = string(row.Manifest)
	}
	dir := catalogRootForTest(f)
	for _, state := range []string{"all", "new", "observed_pass", "persistent", "pending", "gaps"} {
		t.Run(state, func(t *testing.T) {
			t.Parallel()
			_, raw := f.command(t, "issues", "handoff", "--before", "morning", "--after", "evening", "--state", state)
			var ref struct {
				Status string
				Result shiftResult
			}
			if err := json.Unmarshal(raw, &ref); err != nil || ref.Result.Scope.Common != 2 {
				t.Fatalf("CLI reference %v %.300s", err, raw)
			}
			q := ComparisonRequest{Before: refs["morning"], After: refs["evening"], State: state, Limit: 1}
			var rev string
			var all []ComparisonRow
			for {
				cur, err := CompareReports(t.Context(), dir, h, time.Now(), q)
				if err != nil || cur.Status != ref.Status || cur.Counts != ref.Result.Counts || !reflect.DeepEqual(cur.Scope, ref.Result.Scope) || cur.Total != ref.Result.Total || cur.Offset != len(all) {
					t.Fatalf("CLI mismatch: %+v %+v %v", cur, ref, err)
				}
				if rev != "" && rev != cur.Revision {
					t.Fatal("page revision changed")
				}
				rev = cur.Revision
				all = append(all, cur.Rows...)
				if cur.Next == 0 {
					break
				}
				if cur.Next <= q.Offset {
					t.Fatal("did not advance")
				}
				q.Offset = cur.Next
			}
			if len(all) != len(ref.Result.Rows) {
				t.Fatal("row loss")
			}
			for i, r := range all {
				want := ref.Result.Rows[i]
				r.Rank = 0
				if r.Change != want.Change || r.Kind != want.Kind || r.Service != want.Service || r.Next != want.Next {
					t.Fatalf("wrong sorted row: %+v, want %+v", r, want)
				}
			}
		})
	}
}

// An independent full sort is the reference for streamed windows over
// varying offsets. A filtered page may be empty despite a non-empty summary.
func TestComparisonWindowBounded(t *testing.T) {
	t.Parallel()
	var input []shiftRow
	for i := range 128 {
		row := shiftRow{Kind: "finding"}
		row.Transition, row.Present, row.PriorOpen = "persistent", true, true
		row.Finding = fmt.Sprintf("%04d", i)
		row.Device = fmt.Sprint(i / 8)
		row.Open = i%5 != 0
		row.Rank = assess.SeverityLow + assess.Severity(i%3)
		if !row.Open {
			row.Transition = "observed_pass"
		}
		input = append(input, row)
	}
	ref := shiftResult{all: slices.Clone(input)}
	ref.finish(nil, false)
	for _, limit := range []int{1, 5, 20, 100} {
		for _, offset := range []int{0, 1, 20, 27, 128} {
			var o handoffOptions
			o.limit, o.offset, o.state = limit, offset, "all"
			w := comparisonWindow{opt: o, enc: json.NewEncoder(io.Discard)}
			var s shiftResult
			for group := range slices.Chunk(input, 8) {
				s.all = append(s.all, group...)
				if err := w.consume(t.Context(), &s); err != nil {
					t.Fatal(err)
				}
				if len(s.all) != 0 || len(w.kept) >= 2*(offset+limit) {
					t.Fatal("window retained irrelevant material")
				}
			}
			w.trim()
			if s.Counts != ref.Counts || !slices.Equal(w.kept, ref.all[:min(offset+limit, len(input))]) {
				t.Fatalf("window offset=%d limit=%d", offset, limit)
			}
		}
	}
}
