# CairnRun Local Operations & Packaging

This directory contains optional single-host Linux service packaging for an owner-controlled machine.

## Local service deployment
- Copy a verified release binary (`cairnrun`) to `/usr/local/bin/cairnrun`.
- Copy `config/default.toml` to `/etc/cairnrun/default.toml`.
- Create an unprivileged service user `cairnrun` and owner-only state directory `/var/lib/cairnrun` (`chmod 0700`).
- Install `infra/cairnrun.service` into `/etc/systemd/system/cairnrun.service`.
- Never expose `control.sock` over TCP or grant world/group read permissions.

## Online backup and verified restore
1. Take a consistent SQLite WAL backup while running:
   ```sh
   cairnrun backup --data-dir /var/lib/cairnrun --out /var/backups/cairnrun-YYYYMMDD.db
   ```
2. Restore into a fresh private directory and verify SQLite integrity, migration checksums, object SHA-256 digests, and call journal hash chains:
   ```sh
   cairnrun restore --from /var/backups/cairnrun-YYYYMMDD.db --to /var/lib/cairnrun-restored
   ```
3. Stop the daemon cleanly (`systemctl stop cairnrun`), swap state directories, and restart.

## Scope caveat
Systemd hardening is defense-in-depth for the local service host; it does not eliminate host kernel, local root, or native Wasmtime engine trust assumptions (see `THREAT_MODEL.md` and `LIMITATIONS.md`).
