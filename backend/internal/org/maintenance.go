package org

import (
	"context"

	"governedcode/internal/platform/db"
)

// EnsureAuditPartitions creates audit log partitions for the coming months.
func EnsureAuditPartitions(ctx context.Context, q db.Querier) error {
	_, err := q.Exec(ctx, `SELECT governedcode_ensure_audit_partitions(3)`)
	return err
}
