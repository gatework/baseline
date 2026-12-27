package token_test

import (
	"slices"
	"testing"

	"github.com/gatework/net-connector/profiles"

	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/baseline/internal/token"
)

func TestSplit(t *testing.T) {
	t.Parallel()
	got := token.Split(`logging syslog "10.0.0.1" vrouter "mgt vr" udp 514`)
	want := token.Words{"logging", "syslog", "10.0.0.1", "vrouter", "mgt vr", "udp", "514"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
	if got.Int("udp") != 514 || got.At(99) != "" {
		t.Error("accessors")
	}
}

func TestKeyword(t *testing.T) {
	t.Parallel()
	d := profiles.Comware()
	root, err := parse.Tree(t.Context(), parse.Lines("ntp-service frobnicate fast\n bogus-option secret\nsnmp-agent community read public\ninfo-center 10.0.0.1"), parse.TreeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		node *parse.Node
		want string
	}{
		{root.ChildAt(0), "ntp-service frobnicate"},
		{root.ChildAt(0).ChildAt(0), "bogus-option"},
		{root.ChildAt(1), "snmp-agent"},
		{root.ChildAt(2), "info-center"},
	}
	for _, tt := range tests {
		if got := token.Keyword(tt.node, d); got != tt.want {
			t.Errorf("%q: got %q, want %q", tt.node.Text(), got, tt.want)
		}
	}
}
