# ipmi_sensors fixtures

Real `ipmitool` output captured read-only from nidhoggur (Supermicro X11SCA-F,
BMC firmware 1.23) on 2026-12-03 ~16:25 ET, after the fan lead was reseated:

- `sdr-fan-ok.txt`   - `ipmitool sdr type Fan`
- `chassis-ok.txt`   - `ipmitool chassis status`
- `sel-info-clear.txt` - `ipmitool sel info` (empty log)

Same format, values edited to reproduce conditions that were not live when the
fixtures were taken (the morning incident: CPU_FAN2, SYS_FAN1 and SYS_FAN2 at
0 RPM; a pulled lead reads `ns` / `No Reading`; a full SEL as in the findings,
512/512 entries, 0 bytes free, Overflow true):

- `sdr-fan-three-stopped.txt`, `sdr-fan-no-reading.txt`, `sdr-fan-low-rpm.txt`
- `chassis-cooling-fault.txt`
- `sel-info-full.txt`
