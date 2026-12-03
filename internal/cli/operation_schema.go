package cli

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/gatework/baseline/internal/bootstrap"
	"github.com/gatework/baseline/internal/deploy"
	"github.com/gatework/baseline/remediate"
	"github.com/gatework/baseline/report"
	"github.com/gatework/baseline/survey"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/cli/settings"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	op "github.com/gatework/netops/operator"
	"github.com/gatework/netops/store/archive"
	"github.com/gatework/netops/store/backup"
	"github.com/gatework/netops/store/snapshot"
)

// OperationSchema binds each public action to the result emitted by the CLI.
func OperationSchema(id, effect string) map[string]any {
	if effect == "operator_cli" {
		return op.HandoffSchema()
	}
	action, _, _ := strings.Cut(id, ".")
	switch action {
	case "check", "report":
		if strings.HasSuffix(id, ".export") {
			return op.ResultSchemaFor[renderedReport]()
		}
		return alternatives(op.ResultSchemaFor[checkDocument](), op.ResultSchemaFor[renderedReport]())
	case "checks":
		return alternatives(op.ResultSchemaFor[[]checkDescription](), op.ResultSchemaFor[[]struct {
			Topic       string `json:"topic"`
			Checks      int    `json:"checks"`
			Description string `json:"description"`
		}]())
	case "capabilities":
		return op.ResultSchemaFor[[]bootstrap.RepairCapability]()
	case "collect":
		return op.ResultSchemaFor[collectionDocument]()
	case "recheck":
		return op.ResultSchemaFor[[]remediate.RecheckReceipt]()
	case "explain":
		return alternatives(op.ResultSchemaFor[explanation](), op.ResultSchemaFor[struct {
			checkDescription
			Effective *effectiveRule `json:"effective,omitempty"`
		}]())
	case "coverage":
		return op.ResultSchemaFor[struct {
			selectedInventory
			Rows []report.CoverageRow `json:"rows"`
		}]()
	case "survey":
		return op.ResultSchemaFor[struct {
			selectedInventory
			Survey    survey.Survey `json:"survey"`
			Draft     string        `json:"draft,omitempty"`
			DraftFile string        `json:"draft_file,omitempty"`
		}]()
	case "change":
		return repairSchema(id)
	default:
		return storageSchema(id)
	}
}

type renderedReport struct {
	Format      string `json:"format"`
	Path        string `json:"path,omitempty"`
	Report      string `json:"report,omitempty"`
	Basis       string `json:"policy_basis,omitempty"`
	Digest      string `json:"policy_sha256,omitempty"`
	Environment string `json:"environment,omitempty"`
}

type collectionDocument struct {
	bootstrap.Collection
	Path string `json:"path,omitempty"`
}

// AssessedDevice keeps the device identity field visible when reflecting the exported report.
type AssessedDevice = report.Device

type checkDocument struct {
	checkResult
	Collection *collectionDocument `json:"collection,omitempty"`
	Devices    []struct {
		AssessedDevice
		Coverage map[string]evidence.Status `json:"coverage"`
	} `json:"devices"`
}

func repairSchema(id string) map[string]any {
	switch id {
	case "change.plan":
		return op.ResultSchemaFor[struct {
			Digest    string                   `json:"digest"`
			Directory string                   `json:"directory,omitempty"`
			Devices   int                      `json:"devices"`
			Waves     int                      `json:"waves"`
			Actions   map[remediate.Status]int `json:"actions"`
		}]()
	case "change.verify":
		return op.ResultSchemaFor[deploymentDocument]()
	case "change.show":
		return alternatives(op.ResultSchemaFor[planDocument](), op.ResultSchemaFor[deploymentDocument]())
	case "change.show_file", "change.export":
		return op.ResultSchemaFor[planDocument]()
	default:
		panic("undeclared repair output: " + id)
	}
}

// Target subjects nest recursively. The JSON value at each target key is the
// reviewed target document, which includes approved, hold and per-subject values.
type deploymentDocument struct {
	deploy.Report
	Devices map[string]*struct {
		deploy.DeviceReceipt
		Actions map[string]*deploy.ActionReceipt `json:"actions,omitempty"`
	} `json:"devices"`
}

type planDocument struct {
	remediate.Plan
	Directory string `json:"directory,omitempty"`
	Devices   []struct {
		remediate.DevicePlan
		Targets map[string]targetDocument `json:"targets,omitempty"`
		Actions []struct {
			remediate.Action
			Targets map[string]targetDocument `json:"targets,omitempty"`
		} `json:"actions"`
	} `json:"devices"`
}

type targetDocument struct {
	remediate.Target
	Subjects map[string]json.RawMessage `json:"subjects,omitempty"`
}

func localCacheSchema() map[string]any {
	return op.ResultSchemaFor[struct {
		backup.Observations
		Environment string `json:"environment,omitempty"`
		Snapshot    string `json:"snapshot_id,omitempty"`
		Records     []struct {
			backup.Record
			Device *device.Device `json:"device,omitempty"`
		} `json:"records"`
	}]()
}

func localSnapshotSchema() map[string]any {
	return op.ResultSchemaFor[struct {
		ID          string        `json:"snapshot_id"`
		Kind        string        `json:"kind"`
		Environment string        `json:"environment"`
		Counts      backup.Counts `json:"counts"`
		Members     []struct {
			snapshot.Member
			Configuration       backup.Status `json:"configuration_status"`
			ConfigurationDigest string        `json:"configuration_sha256,omitempty"`
		} `json:"members"`
	}]()
}

func alternatives(envelopes ...map[string]any) map[string]any {
	results := make([]any, 0, len(envelopes))
	for _, e := range envelopes {
		props, _ := e["properties"].(map[string]any)
		results = append(results, props["result"])
	}
	return op.WithResultSchema(map[string]any{"anyOf": results})
}

func storageSchema(id string) map[string]any {
	switch id {
	case "cache.status":
		return alternatives(localCacheSchema(), sharedCacheSchema())
	case "snapshot.show":
		return alternatives(localSnapshotSchema(), sharedSnapshotSchema())
	}
	return controlSchema(id)
}

func sharedCacheSchema() map[string]any {
	return op.ResultSchemaFor[struct {
		Environment string `json:"environment"`
		Devices     []struct {
			ConfigurationAttempt *cache.Status `json:"configuration_attempt,omitempty"`
			Configuration        *archive.Head `json:"configuration,omitempty"`
			Device               string        `json:"device"`
			Answers              int           `json:"answers"`
			Recorded             time.Time     `json:"recorded_at,omitzero"`
			Attempt              *cache.Status `json:"attempt,omitempty"`
		} `json:"devices"`
	}]()
}

func controlSchema(id string) map[string]any {
	switch id {
	case "cache.import", "cache.import.preview":
		return op.ResultSchemaFor[struct {
			snapshot.ImportResult
			Environment string            `json:"environment"`
			Kind        string            `json:"kind"`
			Snapshot    string            `json:"snapshot"`
			Members     []snapshot.Member `json:"members"`
			DryRun      bool              `json:"dry_run"`
		}]()
	case "snapshot.list":
		return op.ResultSchemaFor[[]string]()
	case "settings.show":
		return op.ResultSchemaFor[settings.Locations]()
	case "settings.validate":
		return op.ResultSchemaFor[struct {
			Valid bool   `json:"valid"`
			Path  string `json:"path"`
		}]()
	case "settings.import.preview":
		return op.ResultSchemaFor[struct {
			Path        string `json:"path"`
			Destination string `json:"destination"`
			DryRun      bool   `json:"dry_run"`
		}]()
	default:
		panic("undeclared operation output: " + id)
	}
}

func sharedSnapshotSchema() map[string]any {
	return op.ResultSchemaFor[struct {
		snapshot.Manifest
		Members []struct {
			snapshot.Member
			Integrity string `json:"integrity"`
		} `json:"members"`
	}]()
}
