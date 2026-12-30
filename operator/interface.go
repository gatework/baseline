package operator

import (
	"context"
	"time"

	"github.com/gatework/baseline"
	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/iface"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
)

// InterfaceObservation describes administrative configuration only. A zero
// ShutdownLine means the extractor applied the platform default.
type InterfaceObservation struct {
	ObjectKey     string                 `json:"object_key"`
	Kind          baseline.InterfaceKind `json:"kind"`
	Line          int                    `json:"line"`
	ShutdownLine  int                    `json:"shutdown_line,omitempty"`
	Shutdown      bool                   `json:"shutdown"`
	ObservationID string                 `json:"observation_id"`
	ObservedAt    time.Time              `json:"observed_at"`
}

// InspectInterface reads one configured interface from a previously authorized
// environment.PinnedMember. The caller must supply that member's exact Ref and
// DeviceKey. A nonempty gap code means no observation could be established.
func InspectInterface(ctx context.Context, req replay.Request, port string) (InterfaceObservation, string, error) {
	// Administrative state does not depend on authentication coverage.
	cfg, gap, err := inspectPort(ctx, req, port, baseline.FacetInterface)
	if err != nil || gap != "" {
		return InterfaceObservation{}, gap, err
	}
	match := cfg.port
	// The assessment's subject uses the declaration, never the lookup alias.
	return InterfaceObservation{
		ObjectKey: interfaceObject(&req, match.Name), Kind: match.Kind, Line: match.Line,
		Shutdown: match.Shutdown, ShutdownLine: match.ShutdownLine,
		ObservationID: cfg.id, ObservedAt: cfg.at,
	}, "", nil
}

type portInspection struct {
	configurationInspection
	port *baseline.Interface
}

func inspectPort(ctx context.Context, req replay.Request, port string, facets ...evidence.Dimension) (portInspection, string, error) {
	var empty portInspection
	if err := ctx.Err(); err != nil {
		return empty, "", err
	}
	if !iface.Safe(port) {
		return empty, "", op.ErrArguments
	}
	cfg, gap, err := inspectConfiguration(ctx, req, facets...)
	if err != nil || gap != "" {
		return empty, gap, err
	}
	names := profiles.Interfaces()
	key := names.Key(port)
	var match *baseline.Interface
	for i := range cfg.posture.Interfaces {
		if err := ctx.Err(); err != nil {
			return empty, "", err
		}
		p := &cfg.posture.Interfaces[i]
		if names.Key(p.Name) != key {
			continue
		}
		if match != nil {
			return empty, "ambiguous_interface", nil
		}
		match = p
	}
	if match == nil {
		return empty, "interface_not_found", nil
	}
	return portInspection{configurationInspection: cfg, port: match}, "", nil
}

// ResolvePort resolves only ObjectKey on a previously authorized, pinned
// configuration. The returned local join key must never be sent to the client.
// Check all aliases even after an exact object match. The runtime provider
// indexes normalized names, so two declarations can still be ambiguous.
func (o InterfaceObservation) ResolvePort(ctx context.Context, req replay.Request) (string, string, error) {
	if !evidence.Digest(o.ObjectKey).Valid() {
		return "", "", op.ErrArguments
	}
	cfg, gap, err := inspectConfiguration(ctx, req, baseline.FacetInterface)
	if gap != "" || err != nil {
		return "", gap, err
	}
	ports := cfg.posture.Interfaces
	names := profiles.Interfaces()
	for i := range ports {
		if err := ctx.Err(); err != nil {
			return "", "", err
		}
		p := &ports[i]
		if interfaceObject(&req, p.Name) != o.ObjectKey {
			continue
		}
		if p.Kind != baseline.InterfacePhysical || !iface.Safe(p.Name) || len(p.Name) > 64 {
			return "", "unsupported_interface_kind", nil
		}
		key := names.Key(p.Name)
		index := map[string]*baseline.Interface{key: nil}
		indexInterfaces(index, ports)
		if index[key] != p {
			return "", "ambiguous_interface", nil
		}
		if err := ctx.Err(); err != nil {
			return "", "", err
		}
		return p.Name, "", nil
	}
	return "", "interface_not_found", nil
}
