package bootstrap

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/net-connector/driver"
	"github.com/gatework/netops/v2/evidence"
)

type lockFixture struct {
	locks          map[string]string
	planned        []driver.SharedLock
	config         string
	version        string
	ignoreCommit   bool
	dirty          bool
	beforeDispatch func()
}

func (f *lockFixture) Prompt() string { return "admin@FW01>" }
func (f *lockFixture) Config(context.Context) (string, error) {
	if f.beforeDispatch != nil {
		f.beforeDispatch()
	}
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
	return "", errors.New("change through read API")
}
func (f *lockFixture) PreflightSharedLocks(_ context.Context, commands []driver.SharedLock) error {
	if len(commands) != 4 {
		return errors.New("unexpected preview")
	}
	f.planned = commands
	return nil
}
func (f *lockFixture) LockShared(_ context.Context, c driver.SharedLock) error {
	if !slices.Contains(f.planned, c) {
		return errors.New("lock not previewed")
	}
	switch c.Action {
	case driver.AcquireConfigLock, driver.AcquireCommitLock:
		kind := "config-lock"
		if c.Action == driver.AcquireCommitLock {
			kind = "commit-lock"
		}
		if f.locks[kind] != "" {
			return errors.New("lock already taken")
		}
		if !f.ignoreCommit || kind != "commit-lock" {
			f.locks[kind] = "admin " + c.Token
		}
	case driver.ReleaseConfigLock:
		delete(f.locks, "config-lock")
	case driver.ReleaseCommitLock:
		if c.Admin != "admin" {
			return errors.New("unexpected admin")
		}
		delete(f.locks, "commit-lock")
	default:
		return errors.New("unknown lock transition")
	}
	return nil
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
			l, err := preflightLocks(t.Context(), f, "11.1.4")
			if err != nil {
				t.Fatal(err)
			}
			err = l.withCandidate(t.Context(), f, evidence.DigestString("expected"), "11.1.4", func() error {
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

func TestCandidateLostOwnershipBeforeDispatch(t *testing.T) {
	for _, pair := range []struct{ lost, owned string }{{"config-lock", "commit-lock"}, {"commit-lock", "config-lock"}} {
		for _, foreign := range []string{"admin foreign", "admin %s-suffix", "other %s", "admin %s\nadmin %s", "admin foreign\nadmin %s", "admin %s\nadmin foreign"} {
			t.Run(pair.lost+"/"+foreign, func(t *testing.T) {
				f := &lockFixture{locks: map[string]string{}, config: "expected", version: "11.1.4"}
				l, err := preflightLocks(t.Context(), f, f.version)
				if err != nil {
					t.Fatal(err)
				}
				listing := strings.ReplaceAll(foreign, "%s", l.token)
				f.beforeDispatch = func() { f.locks[pair.lost] = listing }
				err = l.withCandidate(t.Context(), f, evidence.DigestString(f.config), f.version, func() error {
					t.Error("commit attempted after lock changed")
					return nil
				})
				if err == nil || f.locks[pair.lost] != listing || f.locks[pair.owned] != "" {
					t.Fatalf("cleanup after ownership loss = %v, locks %v", err, f.locks)
				}
			})
		}
	}
}
