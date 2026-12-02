package bootstrap

import (
	"context"
	"crypto/rand"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/evidence"
)

// candidateSession is the operational read/command port on a PAN-OS session.
type candidateSession interface {
	Show(ctx context.Context, command string) (string, error)
	Config(ctx context.Context) (string, error)
	Prompt() string
}

var panVersion = regexp.MustCompile(`^(11\.[12]|12\.1)\.[0-9]+(-h[0-9]+)?$`)

var panAdmin = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,63}$`)

// withCandidate holds both device locks around the driver's native commit.
// A nonce read from the lock listing proves ownership. A dirty candidate, a
// running-config race or an unrecognized lock response prevents staging.
func withCandidate(ctx context.Context, s candidateSession, expected evidence.Digest, version string, apply func() error) (err error) {
	admin, _, ok := strings.Cut(s.Prompt(), "@")
	if !ok || !panAdmin.MatchString(admin) {
		return errors.New("deploy: candidate administrator unavailable")
	}
	if !panVersion.MatchString(version) {
		return errors.New("deploy: PAN-OS version unsupported")
	}
	info, err := s.Show(ctx, "show system info")
	sysinfo := strings.Split(info, "\n")
	if err != nil || !slices.Contains(sysinfo, "sw-version: "+version) || !slices.Contains(sysinfo, "multi-vsys: off") {
		return errors.New("deploy: PAN-OS version or single-system scope unconfirmed")
	}
	token := "baseline-" + rand.Text()
	lock := func(kind, remove string) (func() error, error) {
		list := "show " + kind + "s"
		_, addErr := s.Show(ctx, "request "+kind+" add comment "+token)
		// The driver may have lost the acknowledgement. Never remove a
		// lock unless a fresh listing identifies our private nonce.
		release := func() error {
			clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			body, err := s.Show(clean, list)
			if err != nil {
				return errors.New("deploy: cannot establish candidate lock ownership")
			}
			if !strings.Contains(body, token) {
				return nil
			}
			if _, err = s.Show(clean, remove); err != nil {
				return errors.New("deploy: candidate lock release unconfirmed")
			}
			body, err = s.Show(clean, list)
			if err != nil || strings.Contains(body, token) {
				return errors.New("deploy: candidate lock release unconfirmed")
			}
			return nil
		}
		if addErr != nil {
			return release, errors.New("deploy: candidate lock acquisition unconfirmed")
		}
		body, err := s.Show(ctx, list)
		if err != nil || !strings.Contains(body, token) {
			return release, errors.New("deploy: candidate lock ownership unconfirmed")
		}
		return release, nil
	}
	releaseConfig, err := lock("config-lock", "request config-lock remove")
	defer func() { err = errors.Join(err, releaseConfig()) }()
	if err != nil {
		return err
	}
	releaseCommit, err := lock("commit-lock", "request commit-lock remove admin "+admin)
	defer func() { err = errors.Join(err, releaseCommit()) }()
	if err != nil {
		return err
	}
	live, err := s.Config(ctx)
	if err != nil || live == "" || evidence.DigestString(live) != expected {
		return errors.New("deploy: candidate differs from reviewed running state")
	}
	return apply()
}
