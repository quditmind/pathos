package diag

// Master key rotation of the encrypted source store (governedcodectl
// rewrap-sources).

var keyRotationEntries = []Entry{
	{
		Code: "GC-PLAT-1014", Area: "PLAT", Category: "integrity", Severity: SevError,
		Title:          "Stored object cannot be rewrapped with the current master key",
		Description:    "`governedcodectl rewrap-sources` could not re-seal the data key of a stored source archive, snapshot or Human Eye evidence file: its master key version is not configured, or its header failed the integrity check.",
		ConfirmedCause: "Opening the object's data key failed (the log line names the object key and the key version found in its header).",
		ProbableCauses: []string{"A previous master key was removed from GOVERNED_CODE_MASTER_KEYS_PREVIOUS before every object was rewrapped", "The object was altered, truncated or copied to another key on disk or in the bucket"},
		Impact:         "The object stays on its old key version (or is unreadable). Imports, scans or evidence downloads that need it fail; the run continues with the other objects.",
		Actions:        []string{"If the key version is not configured: add that version back to GOVERNED_CODE_MASTER_KEYS_PREVIOUS and run `governedcodectl rewrap-sources` again.", "If the object is corrupt: re-import the repository or re-upload the evidence; the damaged object is replaced by the new one."},
		Verify:         []string{"`governedcodectl rewrap-sources --dry-run` reports `remaining=map[]` for every store."},
		Source:         "internal/keyrotation/sources.go, internal/platform/sourcestore/rewrap.go",
	},
	{
		Code: "GC-PLAT-1015", Area: "PLAT", Category: "internal", Severity: SevWarning,
		Title:          "Source store rewrap stopped",
		Description:    "`governedcodectl rewrap-sources` stopped before it reached the end of a store. Progress up to the last checkpoint is kept in the installation audit log.",
		ConfirmedCause: "Listing, reading or writing the store failed, or the command was interrupted (see the log line with this code).",
		ProbableCauses: []string{"The object store or the sources volume was unreachable or full", "The command was stopped (Ctrl+C, container stopped)", "The database was unreachable when the checkpoint was written"},
		Impact:         "Objects after the checkpoint still need the previous master key. Nothing is lost: objects are replaced only after their new copy is complete.",
		Actions:        []string{"Fix the cause and run `governedcodectl rewrap-sources` again: it resumes after the last checkpoint (`--restart` scans from the beginning)."},
		Verify:         []string{"The command ends with \"every stored object uses the current master key\"."},
		AIHelp:         true,
		Source:         "internal/keyrotation/sources.go",
	},
}
