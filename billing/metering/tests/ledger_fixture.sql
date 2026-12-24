-- Disposable regression data only. Apply the foundation migrations before loading it.
INSERT INTO tera_rrj.tera_rrj_usage_ledger
    (entry_id, tenant_id, feature_id, job_id, units_consumed, recorded_at_ms, entry_checksum)
VALUES
    ('test-before', 'fixture-a', 'sample', 'test-before', 900, 99, 'disposable-fixture'),
    ('test-start', 'fixture-a', 'sample', 'test-start', 50000, 100, 'disposable-fixture'),
    ('test-inside', 'fixture-a', 'sample', 'test-inside', 1001, 199, 'disposable-fixture'),
    ('test-end', 'fixture-a', 'sample', 'test-end', 900, 200, 'disposable-fixture'),
    ('test-neighbor', 'fixture-b', 'sample', 'test-neighbor', 77, 125, 'disposable-fixture'),
    ('test-bookkeeping', 'fixture-a', 'R34-F20', 'test-bookkeeping', 100, 150, 'disposable-fixture');
