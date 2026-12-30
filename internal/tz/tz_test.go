package tz_test

import (
	"testing"
	"time"

	"github.com/gatework/baseline/internal/tz"
)

func TestOffsets(t *testing.T) {
	t.Parallel()
	eight := 8 * time.Hour
	tests := []struct {
		name string
		got  func() (time.Duration, bool)
		want time.Duration
		ok   bool
	}{
		{"comware add", func() (time.Duration, bool) { return tz.Signed("add", "08:00:00") }, eight, true},
		{"comware minus", func() (time.Duration, bool) { return tz.Signed("minus", "05:30") }, -(5*time.Hour + 30*time.Minute), true},
		{"comware bad", func() (time.Duration, bool) { return tz.Signed("add", "25:00") }, 0, false},
		{"cisco hours", func() (time.Duration, bool) { return tz.Hours("8", "0") }, eight, true},
		{"cisco negative", func() (time.Duration, bool) { return tz.Hours("-3", "30") }, -(3*time.Hour + 30*time.Minute), true},
		{"named", func() (time.Duration, bool) { return tz.Named("Asia/Chongqing") }, eight, true},
		{"format round trip", func() (time.Duration, bool) { return tz.ParseFormat(tz.Format(-eight)) }, -eight, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := tt.got()
			if got != tt.want || ok != tt.ok {
				t.Errorf("got %v %v", got, ok)
			}
		})
	}
}

func TestOffsetPrecisionAndSyntax(t *testing.T) {
	t.Parallel()
	for text, d := range map[string]time.Duration{
		"+00:00":    0,
		"+08:00":    8 * time.Hour,
		"-00:00:30": -30 * time.Second,
		"+05:32:07": 5*time.Hour + 32*time.Minute + 7*time.Second,
		"-03:30":    -3*time.Hour - 30*time.Minute,
	} {
		got, ok := tz.ParseFormat(tz.Format(d))
		if !ok || got != d || tz.Format(d) != text {
			t.Errorf("round trip %q: %v, %q", text, got, tz.Format(d))
		}
	}
	for _, s := range []string{"++08:00", "+-00:30", "--00:30", "-+00:30", "+08:+7", "+08:-0", "+08:11:+5", "+08:11:-0", "+08:0x02", "+08:", "+08:60", "+01:02:60"} {
		if _, ok := tz.ParseFormat(s); ok {
			t.Errorf("accepted invalid offset %q", s)
		}
	}
	if d, ok := tz.Hours("-0", "30"); !ok || d != -30*time.Minute {
		t.Fatalf("negative zero hours: %v", d)
	}
	for _, m := range []string{"-0", "+5", "+0", "0x01"} {
		if _, ok := tz.Hours("1", m); ok {
			t.Errorf("accepted invalid minute %q", m)
		}
	}
}
