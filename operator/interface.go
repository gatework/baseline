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
