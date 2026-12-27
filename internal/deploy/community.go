package deploy

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/secret"

	"github.com/gatework/baseline/remediate"
)

type migrationState int

const (
	communityBefore migrationState = iota
	communityPrepared
	communityRetired
)

func (s *stageSession) resolve(ctx context.Context, ref string) (string, error) {
	if s.secrets == nil {
		s.secrets = make(map[string]string)
	}
	if s.opt.Resolve == nil {
		return "", errors.New("deploy: missing credential resolver")
	}
	v, err := s.opt.Resolve(ctx, ref)
	if err != nil {
		return "", err
	}
	if prior, ok := s.secrets[ref]; ok && v != prior {
		return "", errors.New("deploy: credential version changed")
	}
	s.secrets[ref] = v
	return v, nil
}

func (s *stageSession) checkCommunity(ctx context.Context, k stageKey, config string, state migrationState) error {
	_, err := s.communityLine(ctx, k, config, state)
	return err
}

func migrationTarget(a remediate.Action) remediate.Target {
	for _, id := range a.Rules {
		if t, ok := a.Targets[id]; ok {
			return t
		}
	}
	return remediate.Target{}
}

func (s *stageSession) communityLine(ctx context.Context, k stageKey, config string, state migrationState) (int, error) {
	a := s.d.Actions[k.action]
	_, lineText, ok := strings.Cut(a.Subject, "/snmp-community-ref:line-")
	line, err := strconv.Atoi(lineText)
	if !ok || err != nil || !slices.Contains(a.Lines, line) || s.opt.Open.Communities == nil {
		return 0, s.stop("community identity unavailable")
	}
	t := migrationTarget(a)
	old, err := s.resolve(ctx, t.PreviousCredentialRef)
	if err != nil {
		return 0, s.stop("original credential unavailable")
	}
	newValue, err := s.resolve(ctx, t.CredentialRef)
	if err != nil || old == newValue || newValue == "" || old == "" {
		return 0, s.stop("replacement credential unavailable or unchanged")
	}
	if s.opt.CheckCommunity == nil || s.opt.CheckCommunity(ctx, s.d.Device, secret.New(newValue)) != nil {
		return 0, s.stop("replacement community violates current policy")
	}
	cs, err := s.opt.Open.Communities(ctx, s.d.Device, config)
	if err != nil {
		return 0, s.stop("community inventory unavailable")
	}
	var oldCount, newCount, newLine int
	for i, c := range cs {
		switch c.Name.Reveal() {
		case old:
			oldCount++
			if state == communityBefore && ((a.CommunityIndex > 0 && i+1 != a.CommunityIndex) || (a.CommunityIndex == 0 && c.Line != line)) {
				return 0, s.stop("original credential does not identify reviewed declaration")
			}
		case newValue:
			newCount++
			newLine = c.Line
			if c.Write || c.ACL != t.ACL {
				return 0, s.stop("replacement credential permission or ACL differs")
			}
		}
	}
	wantOld, wantNew := 1, 1
	if state == communityBefore {
		wantNew = 0
	}
	if state == communityRetired {
		wantOld = 0
	}
	if oldCount != wantOld || newCount != wantNew {
		return 0, s.stop("community migration state differs from reviewed plan")
	}
	return newLine, nil
}
