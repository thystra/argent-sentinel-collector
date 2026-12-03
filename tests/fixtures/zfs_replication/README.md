Fixture logs for tests/test_v0590_zfs_replication_watchdog.py.

`*.jsonl` are Syncoid wrapper ledgers; `min` is minutes before "now" and is
turned into `epoch` when the test runs. `zfs-*.txt` are `zfs list -H -p`
outputs with `{ago:N}` (N minutes before now) for creation times.
Shapes follow nidhoggur 2026-12-03 (HIWRITE :32, NEST-ZFS :07, shared lock).
