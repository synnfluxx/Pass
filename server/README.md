# Pass Sync Server

Zero-knowledge encrypted vault sync server (`GET/PUT /v1/vault`) with SQLite version history (last 30 versions) and per-device Bearer tokens.

## Deploy alongside existing `twogether-caddy-1`

1. Check the Docker network attached to `twogether-caddy-1`:
   ```bash
   docker inspect twogether-caddy-1 --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}'
   ```
2. Prepare the host backup directory owned by UID/GID `65532` (nonroot):
   ```bash
   mkdir -p backups && chown 65532:65532 backups && chmod 0700 backups
   ```
3. Build and start (bind only on `127.0.0.1:8088`, pass `CADDY_NETWORK` if different from `twogether_default`):
   ```bash
   CADDY_NETWORK=twogether_default docker compose up -d --build
   ```
4. Add the snippet from `Caddyfile.snippet` inside `twoogether.duckdns.org { ... }` and reload Caddy in-place:
   ```bash
   docker exec twogether-caddy-1 caddy reload --config /etc/caddy/Caddyfile
   ```

## CLI

```bash
# Device tokens (raw token is printed once; only SHA-256 hash is stored)
docker exec pass-sync /pass-sync device add "MacBook Air"
docker exec pass-sync /pass-sync device add "Android"
docker exec pass-sync /pass-sync device list
docker exec pass-sync /pass-sync device revoke <id-or-name>

# Vault version history & rollback
docker exec pass-sync /pass-sync vault versions
docker exec pass-sync /pass-sync vault rollback <version>

# Consistent online SQLite backup
./scripts/backup.sh
```
