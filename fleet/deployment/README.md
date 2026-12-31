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

The server certificate is valid for 365 days. The server checks it at startup and once a day. When the certificate is missing, unreadable, or expires within `FLEET_CERT_RENEW_DAYS` days (default 30), the server writes a new `server-cert.pem` and `server-key.pem` signed by the existing CA. The CA files are never replaced, so agents keep trusting the CA and do not need to enroll again. A certificate renewed by the daily check is used after the server restarts (`docker compose restart fleet-server`); a certificate renewed at startup is used at once. If you use `FLEET_PUBLIC_HOSTS`, add a new host there and renew (or wait for the renew window) so the new name is in the certificate.

## Backup and restore

The server makes automatic backups. Every `FLEET_BACKUP_INTERVAL_HOURS` hours (default 24, `0` turns it off) it creates a folder `backup-YYYYMMDD-HHMMSS` inside `FLEET_BACKUP_DIR` (default `<data>/backups`; in Docker Compose this is `/backups`, the `./backups` folder on the host). Each folder holds a consistent copy of `fleet.db` (made with SQLite `VACUUM INTO` while the server runs) and a copy of the `tls/` folder. Only the newest `FLEET_BACKUP_KEEP` folders (default 7) are kept; older ones are deleted. The first backup runs at server startup. A failed backup is logged and does not stop the server.

To restore an automatic backup:

1. Stop the server (`docker compose stop fleet-server`, or stop the server process).
2. Copy `backup-YYYYMMDD-HHMMSS/fleet.db` over `<data>/fleet.db` and delete any old `fleet.db-wal` / `fleet.db-shm` files next to it.
3. Copy the files from `backup-YYYYMMDD-HHMMSS/tls/` over `<data>/tls/`.
4. Start the server and log in. Agents continue with their existing certificates because the CA and device rows are restored together.

Keep backup folders private like the data folder: they contain password hashes, session hashes, device inventory, events, incidents, the audit chain and the CA private key.

Manual backup of a running server (online, consistent) also works:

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

## Windows service (agent)

The agent can run as a Windows service, so it keeps protecting the computer after sign-out and without an open window. Run these commands in an elevated Command Prompt on the endpoint. Build the agent first (`cargo build --release -p guardpilot-fleet-agent`) and copy `guardpilot-fleet-agent.exe`, for example to `C:\Program Files\GuardPilot\`.

1. Install the service (automatic start) and point it at your server. The agent reads its configuration from the service environment value:

```bat
sc.exe create GuardPilotFleetAgent binPath= "\"C:\Program Files\GuardPilot\guardpilot-fleet-agent.exe\" --service" start= auto DisplayName= "GuardPilot Fleet Agent"
reg.exe add "HKLM\SYSTEM\CurrentControlSet\Services\GuardPilotFleetAgent" /v Environment /t REG_MULTI_SZ /d "FLEET_AGENT_DATA_DIR=C:\ProgramData\GuardPilot\FleetAgent\0FLEET_CA_CERT=C:\ProgramData\GuardPilotFleet\tls\ca-cert.pem\0FLEET_ADMIN_URL=https://fleet.example.com:8443\0FLEET_AGENT_URL=https://fleet.example.com:8444\0FLEET_ENROLL_TOKEN=<one-time-enrollment-token>" /f
sc.exe start GuardPilotFleetAgent
```

2. Check it: `sc.exe query GuardPilotFleetAgent` shows `RUNNING`. The agent enrolls on first start, stores its identity and CA copy in `FLEET_AGENT_DATA_DIR`, and then sends a heartbeat about every 3 seconds. The console shows the device as online and compliant. Progress is written to `service.log` in the data directory. After enrollment, remove `FLEET_ENROLL_TOKEN` from the `Environment` value and run `sc.exe stop GuardPilotFleetAgent` then `sc.exe start GuardPilotFleetAgent` so the token is no longer stored.

3. Uninstall:

```bat
sc.exe stop GuardPilotFleetAgent
sc.exe delete GuardPilotFleetAgent
```

`sc.exe delete` removes the service and its `Environment` value. Delete the data directory (`C:\ProgramData\GuardPilot\FleetAgent` by default) if you also want to remove the device identity. Revoke the device in the console if the endpoint is no longer managed.

Notes: the service runs as LocalSystem by default, so Windows firewall actions work without a UAC prompt. The enrollment token and CA path must be readable by that account. The service rereads its environment on each start.

## Limits

- Single-node SQLite only; no PostgreSQL adapter is implemented.
- Automatic backups run only while the server is running and are kept on the same host volume by default; copy them to another machine for disaster recovery.
- The server certificate is renewed automatically, but the CA certificate itself does not expire and is never rotated. To replace the CA you must remove `tls/` and enroll all agents again.
- A certificate renewed by the daily background check needs a server restart to take effect; renewal at startup takes effect at once.
