package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/disk"

	"github.com/gatework/baseline/remediate"
)

// ErrCredentialsUnbound allows an offline script to be reviewed while clearly
// identifying that this workstation cannot execute or verify credential-bearing steps.
var ErrCredentialsUnbound = errors.New("deploy: credential versions not bound")

type generations map[string]string

func bindingsPath(digest string) string { return "credentials/" + store.Name(digest) + ".json" }

// BindCredentials records file identity and kernel change-time for the reviewed
// credential versions in private state. Planning never reads credential bytes.
func BindCredentials(ctx context.Context, p remediate.Plan, stateDir, path string) error {
	if err := p.Validate(); err != nil {
		return err
	}
	g := generations{}
	for ref := range credentialRefs(p) {
		f, mark, _, err := openCredential(path, ref)
		if err != nil {
			return ErrCredentialsUnbound
		}
		if err := f.Close(); err != nil {
			return err
		}
		g[ref] = mark
	}
	if len(g) == 0 {
		return nil
	}
	files, err := store.Open(stateDir)
	if err != nil {
		return err
	}
	key := bindingsPath(p.Digest)
	lock, err := files.Lock(ctx, key, 5*time.Second)
	if err != nil {
		return err
	}
	defer lock.Close()
	var prior generations
	err = files.ReadJSON(ctx, key, 0, &prior)
	if err == nil {
		if !maps.Equal(prior, g) {
			return ErrCredentialsUnbound
		}
		return nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	_, err = files.WriteJSONLimit(ctx, key, g, store.DefaultLimit)
	return err
}

var refName = regexp.MustCompile(`^[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+$`)

// BoundFileResolver returns a just-in-time reader of the generations previously
// bound by BindCredentials. The source is a private JSON file or a directory of
// individual version files named NAME@VERSION (each containing one CLI token).
func BoundFileResolver(path, stateDir, planDigest string) ResolveFunc {
	return func(ctx context.Context, ref string) (string, error) {
		if !refName.MatchString(ref) {
			return "", ErrCredentialsUnbound
		}
		files, err := store.OpenExisting(stateDir)
		if err != nil {
			return "", ErrCredentialsUnbound
		}
		var g generations
		if err := files.ReadJSON(ctx, bindingsPath(planDigest), 0, &g); err != nil || g[ref] == "" {
			return "", ErrCredentialsUnbound
		}
		f, mark, individual, err := openCredential(path, ref)
		if err != nil {
			return "", ErrCredentialsUnbound
		}
		defer f.Close()
		if g[ref] != mark {
			return "", ErrCredentialsUnbound
		}
		const limit = 1 << 20
		body, err := io.ReadAll(io.LimitReader(f, limit+1))
		if err != nil || len(body) > limit {
			return "", ErrCredentialsUnbound
		}
		if after, err := generation(f); err != nil || after != mark {
			return "", ErrCredentialsUnbound
		}
		if individual {
			return strings.TrimSuffix(string(body), "\n"), nil
		}
		var values map[string]string
		if json.Unmarshal(body, &values) != nil || values[ref] == "" {
			return "", ErrCredentialsUnbound
		}
		return values[ref], nil
	}
}

func openCredential(path, ref string) (*os.File, string, bool, error) {
	if !filepath.IsAbs(path) || !refName.MatchString(ref) {
		return nil, "", false, ErrCredentialsUnbound
	}
	st, err := os.Lstat(path)
	if err != nil {
		return nil, "", false, err
	}
	individual := st.IsDir()
	if individual {
		path = filepath.Join(path, ref)
		st, err = os.Lstat(path)
	}
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 || disk.CheckPrivate(filepath.Dir(path)) != nil {
		return nil, "", false, ErrCredentialsUnbound
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, "", false, err
	}
	actual, err := f.Stat()
	if err != nil || !os.SameFile(actual, st) || actual.Mode().Perm()&0o077 != 0 {
		_ = f.Close()
		return nil, "", false, ErrCredentialsUnbound
	}
	mark, err := generation(f)
	if err != nil {
		_ = f.Close()
		return nil, "", false, err
	}
	return f, mark, individual, nil
}

func credentialRefs(p remediate.Plan) map[string]bool {
	refs := map[string]bool{}
	addRefs := func(commands []change.Command) {
		for _, c := range commands {
			for _, m := range reference.FindAllStringSubmatch(c.Text, -1) {
				refs[m[1]] = true
			}
		}
	}
	for _, d := range p.Devices {
		for _, a := range d.Actions {
			// Manual migration still needs both generations for read-only
			// identity checks. Never bind unrelated manual command templates.
			if a.Status == remediate.Manual && len(a.Stages) > 0 && a.Stages[0].Name == "add_monitoring_credential" {
				t := migrationTarget(a)
				refs[t.PreviousCredentialRef], refs[t.CredentialRef] = true, true
			}
			if a.Status != remediate.Ready {
				continue
			}
			for _, st := range a.Stages {
				addRefs(st.Commands)
				addRefs(st.Rollback)
			}
		}
	}
	return refs
}

// CheckCredentialBindings verifies the reviewed generations using metadata
// only. Accepting a plan cannot create or replace credential bindings.
func CheckCredentialBindings(ctx context.Context, p remediate.Plan, stateDir, path string) error {
	refs := credentialRefs(p)
	if len(refs) == 0 {
		return nil
	}
	files, err := store.OpenExisting(stateDir)
	if err != nil {
		return err
	}
	var g generations
	if err := files.ReadJSON(ctx, bindingsPath(p.Digest), 0, &g); err != nil || len(g) != len(refs) {
		return ErrCredentialsUnbound
	}
	for ref := range refs {
		f, mark, _, err := openCredential(path, ref)
		if err != nil {
			return ErrCredentialsUnbound
		}
		if err := f.Close(); err != nil || mark == "" || mark != g[ref] {
			return ErrCredentialsUnbound
		}
	}
	return ctx.Err()
}
