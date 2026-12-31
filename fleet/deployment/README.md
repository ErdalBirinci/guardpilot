# Fleet deployment (self-hosted)

Status: **written, not verified with Docker on this host.** The Dockerfile and Compose file were not built or run because Docker was not available on the Windows development host. The server binary itself was built and smoke-tested directly (see `DEVELOPMENT_STATUS.md`).

## Start

```bash
cd fleet/deployment
cp .env.example .env            # edit admin email/password and org name
docker compose up -d --build
docker compose logs -f fleet-server
```

- Console: `https://<host>:8443/` (self-signed CA generated on first start under `/data/tls`).
- Agents connect to `https://<host>:8444` with mTLS.
- Create an enrollment token in the console (Enrollment page) or with `POST /api/enrollment-tokens`.

## TLS note

On first start the server generates a local CA and server certificate in `<data>/tls/`. Browsers show a certificate warning until you trust `ca-cert.pem`. Agents require `FLEET_CA_CERT` pointing at that CA file.

## Backup and restore

All state is in the SQLite database, TLS keys and the console build inside the data volume.

Backup (online, consistent):

```bash
docker compose exec fleet-server sh -c 'sqlite3 /data/fleet.db ".backup /backups/fleet-$(date +%Y%m%d-%H%M%S).db"' 2>/dev/null \
  || docker run --rm -v guardpilot_fleet-data:/data -v "$PWD/backups:/backups" alpine \
       sh -c 'cp /data/fleet.db /backups/fleet-manual.db'
docker run --rm -v guardpilot_fleet-data:/data -v "$PWD/backups:/backups" alpine \
  sh -c 'tar czf /backups/tls-$(date +%Y%m%d).tar.gz -C /data tls'
```

The image does not include the `sqlite3` CLI, so use the file-copy form while the server is stopped for a guaranteed consistent copy: `docker compose stop fleet-server`, copy `/data/fleet.db` and `/data/tls/` out of the volume, then `docker compose start fleet-server`.

Restore:

1. `docker compose stop fleet-server`
2. Replace `fleet.db` and the `tls/` directory in the `guardpilot_fleet-data` volume with the backup copies.
3. `docker compose start fleet-server`
4. Verify: log in, open Audit and use "Verify chains". Agents continue with their existing certificates because the CA and device rows are restored together.

Keep backups private: `fleet.db` contains password hashes, session hashes, device inventory, events, incidents and the audit chain. `tls/ca-key.pem` can issue agent certificates.

## Without Docker

```bash
cargo build --release -p guardpilot-fleet-server
FLEET_DATA_DIR=/var/lib/guardpilot-fleet \
FLEET_ADMIN_BIND=127.0.0.1:8443 FLEET_AGENT_BIND=127.0.0.1:8444 \
FLEET_ADMIN_EMAIL=admin@example.com FLEET_ADMIN_PASSWORD='long-password' \
FLEET_CONSOLE_DIST=$PWD/apps/fleet-console/ui/dist \
target/release/guardpilot-fleet-server
```

Build the console first: `npm --prefix apps/fleet-console/ui ci && npm --prefix apps/fleet-console/ui run build`.

## Limits

- Single-node SQLite only; no PostgreSQL adapter is implemented.
- No built-in TLS certificate renewal tooling beyond per-device certificate rotation; the server certificate is regenerated only when the `tls/` folder is removed (which invalidates pinned CA trust).
- No automatic backup scheduler.
