package issues

import (
	"time"

	"github.com/gatework/baseline/report"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/store/backup"
)

// ClosureLimit explains the strongest known restriction on a source. An empty
// reason does not prove a fix. Recheck must still verify the original evidence,
// identity, policy, independent observation and the specific object.
func ClosureLimit(s report.Source, at time.Time) string {
	if s.VerifiedForClosureAt(at) {
		return ""
	}
	var receipt cache.Source
	if s.Attempt != nil && s.Attempt.Receipt != nil {
		r := s.Attempt.Receipt
		if r.IdentityConflict() {
			return "identity_mismatch"
		}
		receipt = r.Source
	}
	// Never copy unchecked reason strings into a user-facing recommendation.
	switch s.Reason {
	case "identity_mismatch", "identity_conflict", "inventory_identity", "receipt_identity":
		return "identity_mismatch"
	case "integrity_mismatch":
		return "integrity_mismatch"
	case "configuration_missing", "file_missing", "not_in_source":
		return "configuration_missing"
	}
	switch {
	case s.Identity == cache.IdentityMismatch:
		return "identity_mismatch"
	case s.Status == backup.StatusMissing:
		return "configuration_missing"
	case s.Origin == cache.SourceFallback || receipt == cache.SourceFallback:
		return "fallback"
	case s.Origin == cache.SourceReused || receipt == cache.SourceReused || s.Cached:
		return "reused"
	case s.Stale:
		return "stale_evidence"
	case s.TimeBasis == report.TimeFile:
		return "file_mtime"
	case s.TimeBasis == report.TimeBatch:
		return "batch_generated"
	case s.Reason == "future_evidence" || s.TimeBasis == report.TimeObservation && s.CapturedAt.After(at):
		return "future_evidence"
	case s.Incomplete() || s.Status != backup.StatusAvailable || !s.Digest.Valid():
		return "evidence_incomplete"
	case s.TimeBasis != report.TimeObservation || s.CapturedAt.IsZero():
		return "time_unverified"
	case s.Origin == cache.SourceStored && !s.Snapshot.Valid() && s.RecommendationEligible(at):
		return "snapshot_required"
	default:
		return "evidence_incomplete"
	}
}

// ClosureReason translates a known restriction without echoing imported text.
func ClosureReason(code string) string {
	switch code {
	case "":
		return ""
	case "identity_mismatch":
		return "设备身份不一致"
	case "configuration_missing":
		return "缺少运行配置"
	case "integrity_mismatch":
		return "配置完整性校验失败"
	case "stale_evidence":
		return "配置证据已过期"
	case "fallback":
		return "采集失败后使用了历史配置"
	case "reused":
		return "复用已有观测"
	case "file_mtime":
		return "仅有文件修改时间"
	case "batch_generated":
		return "仅有批次生成时间"
	case "time_unverified":
		return "逐设备观测时间无法核验"
	case "future_evidence":
		return "观测时间晚于核验时间"
	case "snapshot_required":
		return "未绑定独立配置快照"
	default:
		return "证据不完整"
	}
}
