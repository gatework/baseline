package bootstrap

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/gatework/netops/evidence"
)

type lockFixture struct {
	locks        map[string]string
	config       string
	version      string
	ignoreCommit bool
	dirty        bool
}

func (f *lockFixture) Prompt() string { return "admin@FW01>" }
func (f *lockFixture) Config(context.Context) (string, error) {
	if f.dirty {
		return "", errors.New("dirty candidate")
	}
	return f.config, nil
}
func (f *lockFixture) Show(_ context.Context, text string) (string, error) {
	words := strings.Fields(text)
	if text == "show system info" {
		return "model: PA-000\nmulti-vsys: off\nsw-version: " + f.version, nil
	}
	if words[0] == "show" {
		return f.locks[strings.TrimSuffix(words[1], "s")], nil
	}
	if words[2] == "remove" {
		delete(f.locks, words[1])
		return "", nil
	}
	if words[2] == "add" && f.locks[words[1]] == "" {
		if !f.ignoreCommit || words[1] != "commit-lock" {
			f.locks[words[1]] = words[4]
		}
		return "", nil
	}
	return "", errors.New("lock already taken")
}
func TestCandidateCommitRequiresOwnedLocksAndUnchangedConfig(t *testing.T) {
	for _, scenario := range []string{"owned", "foreign", "unconfirmed", "dirty", "drift", "version"} {
		t.Run(scenario, func(t *testing.T) {
			f := &lockFixture{locks: map[string]string{}, config: "expected", version: "11.1.4"}
			switch scenario {
			case "foreign":
				f.locks["commit-lock"] = "another-admin"
			case "unconfirmed":
				f.ignoreCommit = true
			case "dirty":
				f.dirty = true
			case "drift":
				f.config = "changed"
			case "version":
				f.version = "12.2.0"
			}
			called := false
			err := withCandidate(t.Context(), f, evidence.DigestString("expected"), "11.1.4", func() error {
				called = true
				if f.locks["commit-lock"] == "" || f.locks["commit-lock"] != f.locks["config-lock"] {
					t.Fatal("commit ran without both owned locks")
				}
				return nil
			})
			if (err == nil) != (scenario == "owned") || called != (scenario == "owned") {
				t.Fatalf("commit %v err %v", called, err)
			}
			if scenario == "foreign" && f.locks["commit-lock"] != "another-admin" {
				t.Fatal("released another operator's lock")
			}
			if f.locks["config-lock"] != "" {
				t.Fatal("configuration lock leaked")
			}
		})
	}
}
