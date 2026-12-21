# Item E (stage-1 import) - implementer-2-backup
- store.py: export VERSION 2 (checksum prefix "exposure-v2|"); parse_export accepts version 1 (stage-1 documents, checksum "exposure-v1|") and 2, rejects other versions/bad checksums as before; version 1 snapshots go through migrate.from_stage1.
- migrate.py: from_stage1(snap) deep-copies the snapshot; today the identity because stage-2 state shapes are still stage-1's. When item B changes shapes (packages keyed by (ecosystem, name)), convert releases/advisories/deployments packages/exposures/plans to ecosystem "plain" here. Idempotency records stay untouched (byte-for-byte replay, no ecosystem field).
- Tests: test_import_stage1 18/27 pass; the 9 failures are all "ecosystem" missing in responses (item B). test_http_infra 71/71 still pass.
