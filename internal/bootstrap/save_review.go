package bootstrap

import (
	"cmp"
	"context"
	"encoding/json"

	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/driver"
	drivers "github.com/gatework/net-connector/vendors"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/baseline/remediate"
)

func reviewProcedure(d remediate.DevicePlan) (evidence.Digest, error) {
	drv, err := drivers.Builtin().Lookup(cmp.Or(d.Device.Platform, d.Device.Vendor))
	if err != nil {
		return "", err
	}
	return persistenceDigest(drv)
}

// On candidate platforms Apply already commits. Bind the native commit
// dialogue separately from the exact stage bodies in the reviewed manifest.
func persistenceDigest(d driver.Driver) (evidence.Digest, error) {
	committer, ok := driver.As[driver.Committer](d)
	if !ok {
		return connector.SaveDigest(d)
	}
	p, err := committer.CommitProcedure([]string{"reviewed-stage"}, driver.CommitOptions{})
	if err != nil {
		return "", err
	}
	if err = p.Validate(); err != nil {
		return "", err
	}
	data, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return evidence.NewHasher("baseline/commit/v1").String("platform", d.Platform()).String("procedure", string(data)).Sum(), nil
}

func (s *nativeSession) CheckSave(ctx context.Context, approved evidence.Digest) error {
	if _, ok := driver.As[driver.Committer](s.Driver()); !ok {
		return s.Session.CheckSave(ctx, approved)
	}
	actual, err := persistenceDigest(s.Driver())
	if err != nil {
		return err
	}
	if approved != actual {
		return failure.New(failure.CodeDrifted, "deploy: commit review")
	}
	return ctx.Err()
}
