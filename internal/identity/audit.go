package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

const AuditGenesisHash = "GENESIS"

// ComputeAuditEntryHash computes the canonical SHA-256 digest binding an audit log entry to its PrevHash link.
func ComputeAuditEntryHash(e AuditLog) string {
	detailsCanon := "{}"
	if len(e.Details) > 0 {
		var parsed any
		if err := json.Unmarshal(e.Details, &parsed); err == nil {
			if encoded, err := json.Marshal(parsed); err == nil {
				detailsCanon = string(encoded)
			}
		} else {
			detailsCanon = string(e.Details)
		}
	}
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%d|%s|%s|%s|%s|%s|%s|%s|%s",
		e.ID,
		e.CreatedAt.UTC().Truncate(time.Microsecond).UnixMicro(),
		e.Actor,
		e.ActorType,
		e.Action,
		e.TargetType,
		e.TargetID,
		detailsCanon,
		e.IPAddress,
		e.PrevHash,
	)
	return hex.EncodeToString(h.Sum(nil))
}

// VerifyAuditSequence checks chronological integrity across ordered oldest-to-newest audit entries.
func VerifyAuditSequence(entries []AuditLog) AuditChainVerification {
	if len(entries) == 0 {
		return AuditChainVerification{Valid: true, CheckedRows: 0}
	}
	expectedPrev := AuditGenesisHash
	for i, e := range entries {
		if e.PrevHash != expectedPrev {
			return AuditChainVerification{
				Valid:       false,
				CheckedRows: i + 1,
				BrokenIndex: i,
				BrokenID:    e.ID,
				Reason:      "prev_hash mismatch",
			}
		}
		if expectedHash := ComputeAuditEntryHash(e); e.EntryHash != expectedHash {
			return AuditChainVerification{
				Valid:       false,
				CheckedRows: i + 1,
				BrokenIndex: i,
				BrokenID:    e.ID,
				Reason:      "entry_hash mismatch",
			}
		}
		expectedPrev = e.EntryHash
	}
	return AuditChainVerification{Valid: true, CheckedRows: len(entries)}
}
