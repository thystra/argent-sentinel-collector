# disk_temperature fixtures

Real `smartctl 7.4 -i -A -n standby` output captured read-only from nidhoggur
(smartmontools local build, kernel 6.8) on 2026-12-03 ~16:28 ET:

- `smartctl-sas-seagate.txt`  SAS, ST16000NM002G (the ARCHIVE disk
  scsi-35000c500cbb9bca7; 44 C now, trip 60 C)
- `smartctl-ata-seagate.txt`  SATA behind the HBA, ST8000VN004 (attribute 194
  raw `37 (0 14 0 0 0)`, attribute 190 `In_the_past`)
- `smartctl-ata-kingston.txt` SATA SSD (attribute 194 raw `39 (Min/Max 10/47)`; attribute list trimmed)
- `smartctl-nvme.txt`         NVMe composite temperature (the sensor lines are
  hotter than the composite and must be ignored)
- `smartctl-scan.txt`         `smartctl --scan` as the host prints it

`smartctl-standby.txt` is the one-line form smartctl prints for `-n standby`
on a sleeping drive (exit status 2). The tests edit the real SAS output to
reproduce the 55-58 C afternoon the ARCHIVE disk had.
