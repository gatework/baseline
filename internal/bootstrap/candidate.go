package bootstrap

import (
	"context"
	"crypto/rand"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gatework/net-connector/driver"
	"github.com/gatework/netops/v2/evidence"
)

// candidateSession is the operational read/command port on a PAN-OS session.
type candidateSession interface {
	PreflightSharedLocks(ctx context.Context, actions []driver.SharedLock) error
	LockShared(ctx context.Context, action driver.SharedLock) error
	Show(ctx context.Context, command string) (string, error)
	Config(ctx context.Context) (string, error)
	Prompt() string
}

var panVersion = regexp.MustCompile(`^(11\.[12]|12\.1)\.[0-9]+(-h[0-9]+)?$`)

var panAdmin = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,63}$`)

// candidateLocks freezes the exact masked lock commands reviewed before
// execution. A changed CLI identity invalidates the preview.
type candidateLocks struct {
	admin, token                                 string
	config, commit, releaseCommit, releaseConfig driver.SharedLock
}

func preflightLocks(ctx context.Context, s candidateSession, version string) (candidateLocks, error) {
	admin, _, ok := strings.Cut(s.Prompt(), "@")
	if !ok || !panAdmin.MatchString(admin) {
		return candidateLocks{}, errors.New("deploy: candidate administrator unavailable")
	}
	if !panVersion.MatchString(version) {
		return candidateLocks{}, errors.New("deploy: PAN-OS version unsupported")
	}
	token := "baseline-" + rand.Text()
	l := candidateLocks{
		admin: admin, token: token,
		config:        driver.SharedLock{Action: driver.AcquireConfigLock, Token: token},
		commit:        driver.SharedLock{Action: driver.AcquireCommitLock, Token: token},
		releaseCommit: driver.SharedLock{Action: driver.ReleaseCommitLock, Admin: admin},
		releaseConfig: driver.SharedLock{Action: driver.ReleaseConfigLock},
	}
	return l, s.PreflightSharedLocks(ctx, []driver.SharedLock{l.config, l.commit, l.releaseCommit, l.releaseConfig})
}

// Accept a single row that ties our exact nonce to the expected owner.
// Unknown layout, repeated nonce and a nonce inside another comment do not
// establish ownership. Never infer ownership from the administrator alone.
func (l candidateLocks) owns(body string) bool {
	if strings.Count(body, l.token) != 1 {
		return false
	}
	// A remove action targets the administrator, so a second entry for
	// that account could belong to another session using the same login.
	found := false
	for row := range strings.SplitSeq(body, "\n") {
		fields := strings.Fields(row)
		if len(fields) == 0 || fields[0] != l.admin {
			continue
		}
		if found || len(fields) < 2 || fields[len(fields)-1] != l.token {
			return false
		}
		found = true
	}
	return found
}

func (l candidateLocks) verify(ctx context.Context, s candidateSession, list string) error {
	body, err := s.Show(ctx, list)
	admin, _, ok := strings.Cut(s.Prompt(), "@")
	if err != nil || !ok || admin != l.admin || !l.owns(body) {
		return errors.New("deploy: candidate lock ownership unconfirmed")
	}
	return nil
}

// Release only if a fresh listing proves the exact lock is still ours. A
// successful commit may already have released it. An ambiguous reply must
// never cause another remove request.
func (l candidateLocks) release(ctx context.Context, s candidateSession, list string, remove driver.SharedLock) error {
	clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	body, err := s.Show(clean, list)
	if err != nil {
		return errors.New("deploy: cannot establish candidate lock ownership")
	}
	if !strings.Contains(body, l.token) {
		return nil
	}
	admin, _, ok := strings.Cut(s.Prompt(), "@")
	if !ok || admin != l.admin || !l.owns(body) {
		return errors.New("deploy: ambiguous candidate lock ownership")
	}
	if err = s.LockShared(clean, remove); err != nil {
		return errors.New("deploy: candidate lock release unconfirmed")
	}
	body, err = s.Show(clean, list)
	if err != nil || strings.Contains(body, l.token) {
		return errors.New("deploy: candidate lock release unconfirmed")
	}
	return nil
}

// withCandidate holds both device locks around the driver's native commit.
// A nonce read from the lock listing proves ownership. A dirty candidate, a
// running-config race or an unrecognized lock response prevents staging.
func (l candidateLocks) withCandidate(ctx context.Context, s candidateSession, expected evidence.Digest, version string, apply func() error) (err error) {
	admin, _, ok := strings.Cut(s.Prompt(), "@")
	if !ok || admin != l.admin || l.token == "" {
		return errors.New("deploy: candidate administrator changed")
	}
	info, err := s.Show(ctx, "show system info")
	sysinfo := strings.Split(info, "\n")
	if err != nil || !slices.Contains(sysinfo, "sw-version: "+version) || !slices.Contains(sysinfo, "multi-vsys: off") {
		return errors.New("deploy: PAN-OS version or single-system scope unconfirmed")
	}
	const configList, commitList = "show config-locks", "show commit-locks"
	// An acknowledgement can be lost, so schedule the ownership check
	// even when acquisition itself reports an error.
	defer func() { err = errors.Join(err, l.release(ctx, s, configList, l.releaseConfig)) }()
	if err = s.LockShared(ctx, l.config); err != nil {
		return errors.New("deploy: candidate configuration lock acquisition unconfirmed")
	}
	if err = l.verify(ctx, s, configList); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, l.release(ctx, s, commitList, l.releaseCommit)) }()
	if err = s.LockShared(ctx, l.commit); err != nil {
		return errors.New("deploy: candidate commit lock acquisition unconfirmed")
	}
	if err = l.verify(ctx, s, commitList); err != nil {
		return err
	}
	live, err := s.Config(ctx)
	if err != nil || live == "" || evidence.DigestString(live) != expected {
		return errors.New("deploy: candidate differs from reviewed running state")
	}
	if err = l.verify(ctx, s, configList); err != nil {
		return err
	}
	if err = l.verify(ctx, s, commitList); err != nil {
		return err
	}
	return apply()
}
