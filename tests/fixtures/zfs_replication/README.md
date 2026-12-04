Fixture logs for tests/test_v0590_zfs_replication_watchdog.py.

`*.jsonl` are Syncoid wrapper ledgers; `min` is minutes before "now" and is
turned into `epoch` when the test runs. `zfs-*.txt` are `zfs list -H -p`
outputs with `{ago:N}` (N minutes before now) for creation times.
Shapes follow nidhoggur 2026-12-03 (HIWRITE :32, NEST-ZFS :07, shared lock).

`zfs-snaps-*.txt` lines are `name<TAB>guid<TAB>{ago:N}` (`zfs list -t
snapshot -H -p -o name,guid,creation`); the tests derive the source side by
renaming the archive datasets to HIWRITE / NEST-ZFS (all snapshots common).
`zpool-status-archive-expected.txt` is nidhoggur's NEST-ARCHIVE-ZFS status
of 2026-12-03 with the one single-read CKSUM error (6 on
`scsi-35000c500cbb9bca7`, repaired) zeroed: three OFFLINE members, one per
mirror, is the expected state. `ledger-from-wrapper.jsonl` is real output of
`syncoid-ledger.sh` (family-infrastructure `roles/zfs_syncoid_jobs`).
