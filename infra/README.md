# Linux service packaging

[Repository overview](../README.md) · [Operations guide](../DEPLOYMENT_AND_OPERATIONS.md) · [Service unit](cairnrun.service)

Use this optional systemd unit to run CairnRun on a single owner-controlled Linux host.

## Install the service
- Copy a verified release binary (`cairnrun`) to `/usr/local/bin/cairnrun`.
- Copy `config/default.toml` to `/etc/cairnrun/default.toml`.
- Create an unprivileged service user `cairnrun` and owner-only state directory `/var/lib/cairnrun` (`chmod 0700`).
- Install `infra/cairnrun.service` into `/etc/systemd/system/cairnrun.service`.
- Never expose `control.sock` over TCP or grant world/group read permissions.

## Back up and restore
1. Take a consistent SQLite WAL backup while running:
   ```sh
   cairnrun backup --data-dir /var/lib/cairnrun --out /var/backups/cairnrun-YYYYMMDD.db
   ```
2. Restore into a fresh private directory and verify SQLite integrity, migration checksums, object SHA-256 digests, and call journal hash chains:
   ```sh
   cairnrun restore --from /var/backups/cairnrun-YYYYMMDD.db --to /var/lib/cairnrun-restored
   ```
3. Stop the daemon cleanly (`systemctl stop cairnrun`), swap state directories, and restart.

## Trust boundaries

Systemd hardening adds host-level constraints. The trusted kernel, local root, and native Wasmtime engine remain part of the [threat model](../THREAT_MODEL.md). See the [runtime limitations](../LIMITATIONS.md) for the verification scope.
