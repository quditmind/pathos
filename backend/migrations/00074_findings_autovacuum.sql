-- +goose Up
-- Vacuum findings after 2 % of its rows changed instead of PostgreSQL's
-- default 20 % (inserts too). The aggregate pages read findings through
-- index-only scans (the open-SCA package index for the vulnerable-dependency
-- count, findings_repo_timeline_idx for business-unit and repository-scoped
-- trends); a page changed since the last vacuum has to be read from the
-- table instead. With 10 million findings the default waits for 2 million
-- changed rows; measured: 200,000 changed rows (2 %) cost the dashboard
-- 0.3 s, 800,000 with a cold cache made it time out
-- (docs/PERFORMANCE.md, "Aggregate pages at 10 million findings").
ALTER TABLE findings SET (autovacuum_vacuum_scale_factor = 0.02, autovacuum_vacuum_insert_scale_factor = 0.02);

-- +goose Down
ALTER TABLE findings RESET (autovacuum_vacuum_scale_factor, autovacuum_vacuum_insert_scale_factor);
