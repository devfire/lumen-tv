# Lumen TV

Self-hosted, single-household Rust backend proxy for an Android TV photo slideshow [app](https://github.com/devfire/lumen-tv-client).

Lumen TV:
- Holds your Google Photos and Amazon Photos credentials encrypted at rest (ChaCha20-Poly1305) — TVs never see provider tokens, cookies, or upstream URLs.
- Syncs your Google Photos library (resumable initial sync + periodic delta sync) and Amazon Photos library (resumable mark-and-sweep sync).
- Serves a deterministic, deduplicated, stateless whole-library or per-album slideshow of photos and videos over a provider-neutral HTTP API.
- Proxies image bytes through a local disk cache with TTL, stale-if-error grace, negative caching, LRU eviction, and bounded prefetch.
- Streams Google videos through the server with `Range` support.
- Includes a lightweight household admin web UI for linking accounts, approving TV pairings, and monitoring/triggering syncs.

> **Scope**: whole-library and per-album slideshows of photos and Google videos, excluding trashed, archived, and locked items and showing one copy of each duplicate. Amazon videos are not shown, and there is no favorites filter.

---

## Threat Model & Important Warnings

- **Trusted LAN only — NEVER port-forward this service to the public internet.** Lumen TV serves plain HTTP on your home network. Device bearer tokens and admin credentials are bearer-equivalent on the LAN.
- **Use a dedicated Google account where practical.** Because Lumen uses Google's unofficial mobile API, Google can change endpoints or trigger `NeedsBrowser` / account blocks at any time.
- **Back up your master key (`LUMEN_SECRET_KEY` or `/data/secret.key`).** Stored Google credentials are encrypted with this key. If you lose the key, existing encrypted credentials cannot be decrypted and you must generate a new key and re-link your Google account(s).

---

## Quick Start (Docker Compose)

### 1. Configure secrets

Copy `.env.example` to `.env`, generate a 32-byte base64 master key, and choose an admin password:

```sh
cp .env.example .env
openssl rand -base64 32
```

Edit `.env` and fill in:

```dotenv
LUMEN_PORT=8080
LUMEN_SECRET_KEY=<paste output of openssl rand -base64 32>
LUMEN_ADMIN_PASSWORD=<choose a strong household admin password>
```

> **Alternative (key file instead of `LUMEN_SECRET_KEY`)**: If you prefer storing the master key in `/data/secret.key` (mode `0600`) inside the data volume instead of in `.env`, leave `LUMEN_SECRET_KEY` empty; the `init` step below creates it.

### 2. Initialize and start

`lumen serve` fails closed until the data volume is initialized, so run
`init` once first (idempotent — safe to re-run). It creates the default
`config.toml`, the master key file (if `LUMEN_SECRET_KEY` is unset), and the
migrated database:

```sh
docker compose run --rm lumen init
docker compose up -d
```

This pulls the released image (`ghcr.io/devfire/lumen-tv:1.0.0`). To build
from source instead, run `docker compose up -d --build`.

Verify the server is healthy:

```sh
curl -fsS http://localhost:8080/healthz
curl -fsS http://localhost:8080/readyz
docker compose exec lumen lumen doctor
```

> **Volume permissions**: The container runs as non-root `uid:gid 10001:10001`. The default named volume (`lumen-data:/data`) is initialized with the right ownership automatically. If you switch `compose.yaml` to a host bind mount (`./data:/data`), make sure the host directory is writable by `10001:10001` (e.g., `chown -R 10001:10001 ./data`).

---

## Linking a Google Photos Account

Lumen exchanges a single-use Google EmbeddedSetup `oauth_token` cookie for a long-lived encrypted master token.

> **Use a laptop or desktop browser** for this step — opening browser DevTools to read cookies is awkward on a phone.

### Step 1: Obtain the `oauth_token` cookie

1. Open `https://accounts.google.com/EmbeddedSetup` in a desktop browser (a private/incognito window is ideal).
2. Sign in to the Google account whose photos you want to display.
3. Open browser DevTools (`F12` or `Cmd+Opt+I`):
   - **Chrome / Edge / Brave**: **Application** tab → **Cookies** → `https://accounts.google.com`
   - **Firefox**: **Storage** tab → **Cookies** → `https://accounts.google.com`
4. Find the cookie named **`oauth_token`** and copy its value.

### Step 2: Submit the cookie to Lumen

**Option A — Admin Web UI (recommended):**

1. Open `http://<lumen-host>:8080/link` in your browser and sign in with `LUMEN_ADMIN_PASSWORD`.
2. Paste the `oauth_token` cookie and click **Link account**.

**Option B — CLI (Docker or local):**

Pass the cookie via `LUMEN_OAUTH_TOKEN` rather than `--oauth-token` so it does not land in your shell history:

```sh
# Docker Compose
LUMEN_OAUTH_TOKEN='<paste cookie>' docker compose exec -T -e LUMEN_OAUTH_TOKEN lumen lumen google link

# Local binary
LUMEN_OAUTH_TOKEN='<paste cookie>' lumen google link
```

### Single-use cookie & re-linking

- The `oauth_token` cookie is **single-use**. Lumen exchanges it exactly once and immediately persists the encrypted master token.
- If linking fails, or if an account later switches to `needs_relink` (e.g. `BadAuthentication` / `NeedsBrowser`), obtain a **fresh** `oauth_token` cookie from `EmbeddedSetup` before trying again — never reuse an old one.

### Syncing the library

- Once linked, the background sync worker runs automatically (every 30 minutes by default, with jitter).
- To start syncing immediately, open `http://<lumen-host>:8080/` and click **Sync all now** (or **Sync now** on a single account), or run:

```sh
docker compose exec lumen lumen google sync
```

Initial syncs are committed one page per SQLite transaction, so if interrupted they resume cleanly from the last committed page.

---

## Linking an Amazon Photos Account

Lumen authenticates against Amazon Photos using three browser session cookies extracted from a logged-in desktop browser session, then encrypts and stores them at rest with ChaCha20-Poly1305.

> **Use a laptop or desktop browser** for this step so you can copy cookies from DevTools.

### Step 1: Obtain your Amazon Photos session cookies

1. Sign in to Amazon Photos in a desktop browser:
   - US: `https://www.amazon.com/photos`
   - Regional: `amazon.ca`, `amazon.co.uk`, `amazon.de`, `amazon.fr`, `amazon.it`, `amazon.es`, `amazon.co.jp`, or `amazon.com.au`
2. Open browser DevTools (`F12` or `Cmd+Opt+I`):
   - **Chrome / Edge / Brave**: **Application** tab → **Cookies** → `https://www.amazon.<tld>`
   - **Firefox**: **Storage** tab → **Cookies** → `https://www.amazon.<tld>`
3. Copy the values of these three cookies:
   - **`session-id`** (e.g. `133-1234567-1234567`)
   - **`ubid-main`** (or your regional equivalent: `ubid-acbca`, `ubid-acbuk`, `ubid-acbde`, `ubid-acbfr`, `ubid-acbit`, `ubid-acbes`, `ubid-acbjp`, `ubid-acbau`)
   - **`at-main`** (or your regional equivalent: `at-acbca`, `at-acbuk`, `at-acbde`, `at-acbfr`, `at-acbit`, `at-acbes`, `at-acbjp`, `at-acbau` — starts with `Atza|...`)

Lumen accepts the cookies in any of these formats (both hyphenated and underscore keys such as `ubid_main` / `at_main` are accepted):
- A `Cookie` header string: `session-id=...; ubid-main=...; at-main=...` (extra cookies in a pasted browser `Cookie` header are ignored)
- A JSON object: `{"session-id": "...", "ubid-main": "...", "at-main": "..."}`
- Newline-separated `key=value` pairs

### Step 2: Link the account

**Option A — Admin Web UI:**

1. Open `http://<lumen-host>:8080/link` and sign in with `LUMEN_ADMIN_PASSWORD`.
2. In the **Amazon Photos** card, enter an account email or label, pick your Amazon region, paste the three cookie values into their fields, and click **Link Amazon account**.

**Option B — CLI:**

Pass the cookies via `LUMEN_AMAZON_COOKIES` rather than `--cookies` so secrets stay out of shell history. Add `--link-devices` to grant all existing paired TVs access immediately:

```sh
# Local binary
export LUMEN_AMAZON_COOKIES='session-id=133-...; ubid-main=133-...; at-main=Atza|...'
lumen amazon link --email you@example.com --link-devices

# Docker Compose
LUMEN_AMAZON_COOKIES='session-id=133-...; ubid-main=133-...; at-main=Atza|...' \
  docker compose exec -T -e LUMEN_AMAZON_COOKIES lumen \
  lumen amazon link --email you@example.com --link-devices
```

Lumen verifies the cookies against Amazon's `/drive/v1/account/usage` endpoint before saving. The regional domain (`com`, `ca`, `co.uk`, `de`, `fr`, `it`, `es`, `co.jp`, `com.au`) is inferred automatically from your `ubid-*`/`at-*` cookie names; you can override it with `--tld <tld>` if needed.

### Syncing, re-linking, and unlinking

- **Sync**: Once linked, the background sync worker syncs Amazon accounts automatically alongside Google accounts. To sync immediately from the CLI:
  ```sh
  lumen amazon sync
  # or inside Docker Compose:
  docker compose exec lumen lumen amazon sync
  ```
  Pages commit transactionally to SQLite, resuming from the last offset on interruption. Deleted photos are removed by a sync that pages the whole library without interruption while it stays unchanged; otherwise removal waits for a later sync.
- **Expired cookies (`needs_relink`)**: Amazon browser cookies expire periodically. When an account enters `needs_relink`, grab fresh cookies from Amazon Photos in your browser and link again with the same email, on `/link` or with `lumen amazon link --email <same-email>`, to update the stored credentials in place.
- **Unlink**: Permanently remove an Amazon account, its synced metadata, and its cached images:
  ```sh
  lumen amazon unlink <ACCOUNT_ID>
  ```

---

## Pairing a TV

Pairing uses a device-code flow (codes expire after 10 minutes, are single-use, and lock after 5 failed guesses):

1. The TV app sends `POST /v1/pair` and displays the 8-character user code (`XXXX-XXXX`) and QR/verify URL.
2. On your phone or laptop, open `http://<lumen-host>:8080/pair` (or scan the QR), enter the code, name the TV, choose which linked accounts it can display, and click **Approve TV**.
   - CLI alternative:
     ```sh
     docker compose exec lumen lumen pair approve ABCD-EFGH --name "Living Room TV"
     ```
3. The TV polls `POST /v1/pair/poll` and receives a device bearer token (`Authorization: Bearer <token>`).

### Quick end-to-end `curl` check

```sh
# 1. Start a pairing session (simulates the TV)
curl -sS -X POST http://localhost:8080/v1/pair | jq .

# 2. Approve the returned user_code in the web UI (/pair) or via CLI:
#    docker compose exec lumen lumen pair approve <USER_CODE> --name "Test TV"

# 3. Poll with the returned device_code to claim the device token
curl -sS -X POST http://localhost:8080/v1/pair/poll \
  -H 'Content-Type: application/json' \
  -d '{"device_code":"<DEVICE_CODE>"}' | jq .

# 4. Fetch account summary and first slideshow photo
export T="<DEVICE_TOKEN>"
curl -sS -H "Authorization: Bearer $T" http://localhost:8080/v1/me | jq .
curl -sS -H "Authorization: Bearer $T" "http://localhost:8080/v1/slideshow/next?size=1080p" | jq .

# 5. Fetch the returned image_url twice to confirm MISS -> HIT caching
curl -sS -D - -o /dev/null -H "Authorization: Bearer $T" "http://localhost:8080<IMAGE_URL>" | grep -iE '^(http|x-cache|etag|cache-control|age):'
curl -sS -D - -o /dev/null -H "Authorization: Bearer $T" "http://localhost:8080<IMAGE_URL>" | grep -iE '^(http|x-cache|etag|cache-control|age):'
```

---

## Configuration

Lumen loads defaults → TOML config file (if present) → environment variable overlay. Unknown TOML keys are rejected (`deny_unknown_fields`), and secrets are accepted from the environment (or `/data/secret.key` for the master key) only — never from `config.toml`.

### Environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `LUMEN_CONFIG` | `data/config.toml` (`/data/config.toml` in Docker) | Path to optional TOML config file. |
| `LUMEN_DATA_DIR` | `data` (`/data` in Docker) | Directory holding `lumen.db`, `cache/`, and optional `secret.key`. |
| `LUMEN_BIND` | `127.0.0.1:8080` (`0.0.0.0:8080` in Docker) | Socket address for the HTTP server. |
| `LUMEN_SECRET_KEY` | *(none)* | Base64-encoded 32-byte master key. Falls back to `<data_dir>/secret.key` (fails closed if missing). |
| `LUMEN_ADMIN_PASSWORD` | *(none)* | Password for the admin web UI. If unset, all admin routes fail closed with `503 Service Unavailable`. |
| `LUMEN_OAUTH_TOKEN` | *(none)* | Single-use Google EmbeddedSetup cookie for `lumen google link` CLI. |
| `LUMEN_AMAZON_COOKIES` | *(none)* | Amazon Photos session cookies (`session-id`, `ubid-*`, `at-*`) for `lumen amazon link` CLI. |
| `RUST_LOG` | `info` | `tracing` log filter (e.g. `info`, `lumen_tv=debug`). |

### Example `config.toml`

Run `lumen init` to write this file with defaults:

```toml
data_dir = "/data"

[server]
bind = "0.0.0.0:8080"
shutdown_drain_secs = 15

[cache]
ttl_secs = 604800          # 7 days fresh TTL
grace_secs = 2592000       # 30 days stale-if-error grace window
neg_ttl_secs = 600         # 10 minutes negative cache for origin 404s
max_bytes = 2147483648     # 2 GiB total disk cache cap
max_object_bytes = 67108864 # 64 MiB per-image cap

[sync]
interval_secs = 1800       # 30 minutes between periodic background syncs (minimum 60)
```
This is the server default; each linked account can override it (or be set to manual-only) on the admin **Settings** page.

---

## CLI Reference

```sh
lumen [--config <PATH>] <COMMAND>
```

| Command | Description |
| --- | --- |
| `lumen init` | Create data/cache directories, default `config.toml`, `secret.key` (if `LUMEN_SECRET_KEY` is unset), and SQLite database. |
| `lumen healthcheck` | Exit 0 only if the running server's `/readyz` answers `200` (Docker `HEALTHCHECK`). |
| `lumen doctor` | Read-only check: validates config, master key, SQLite DB, row counts, and verifies stored credentials decrypt. |
| `lumen serve` | Start the HTTP server (TV API, pairing, image proxy, admin web UI, background sync worker, and 10-minute cache janitor). |
| `lumen google link [--link-devices]` | Link a Google account using `LUMEN_OAUTH_TOKEN` (or `--oauth-token`). |
| `lumen google sync [--account-id <ID>] [--resync]` | Run an init or delta sync for all (or one) linked Google accounts. |
| `lumen google unlink <ACCOUNT_ID>` | Permanently unlink a Google account and purge its metadata and cached images. |
| `lumen amazon link --email <EMAIL> [--tld <TLD>] [--link-devices]` | Link or relink an Amazon Photos account using `LUMEN_AMAZON_COOKIES` (or `--cookies`). |
| `lumen amazon sync [--account-id <ID>] [--resync]` | Sync all (or one) linked Amazon Photos accounts. |
| `lumen amazon unlink <ACCOUNT_ID>` | Permanently unlink an Amazon Photos account and purge its metadata and cached images. |
| `lumen pair approve <CODE> [--name <NAME>] [--account-id <ID>]` | Approve a pending TV pairing code from the CLI. |
| `lumen pair list` | List paired TVs and their linked accounts. |
| `lumen pair set-accounts <DEVICE_ID> (--account-id <ID>... \| --clear)` | Replace the accounts a TV can display. |
| `lumen pair revoke <DEVICE_ID>` | Revoke a TV and invalidate its token. |
| `lumen cache gc` | Run offline cache GC (expired entries, missing files, LRU eviction over `cache.max_bytes`, orphan cleanup). |

---

## HTTP API Summary

### Health probes (unauthenticated)
- `GET /healthz` — process liveness check (no external dependencies).
- `GET /readyz` — readiness check (verifies SQLite is reachable and server is not draining).

### Pairing (unauthenticated, rate-limited)
- `POST /v1/pair` — create a pairing code (`{device_code, user_code, verify_url, expires_in, interval}`).
- `POST /v1/pair/poll` — poll with `{"device_code": "..."}` until approved (`status: "pending" | "approved"`).

### TV API (`Authorization: Bearer <device_token>`)
- `GET /v1/me` — device name, linked accounts + status (`ok`, `syncing`, `needs_relink`), eligible item count.
- `GET /v1/slideshow/next?position=N&size=1080p` — next slide in deterministic per-device order (triggers bounded background prefetch).
- `GET /v1/slideshow/prev?position=N&size=1080p` — previous slide.
- `GET /v1/slideshow/peek?position=N&n=3&size=1080p` — upcoming slides (`n` capped at 8 server-side).
- `GET /v1/albums` — albums (Google collections) visible to the device: `{id, account_id, title, item_count, provider_item_count, cover_image_url}`. `item_count` is the slideshow-visible (eligible, deduplicated) photo and video count; `provider_item_count` is Google's raw count (includes videos and duplicate copies). Includes auto-generated collections (e.g. trips) alongside user albums.
- Slideshow endpoints accept `album_id=<id>` (from `GET /v1/albums`) to restrict playback to that album; unknown or unlinked albums return `404`. Album membership syncs automatically with the library (an album photo is a media copy pointing at the collection); albums deleted upstream disappear on the next full resync.
- `GET /v1/media/{id}/image?size=720p|1080p|4k` — cached image bytes with `ETag`, `Cache-Control`, `Age`, `X-Cache: HIT|MISS|STALE`, and `If-None-Match` → `304`. For a video this is its still frame.
- `GET /v1/media/{id}/video` — streams a Google video at the highest transcoded resolution available. Supports `Range` (`206` / `416`) and is not cached (`Cache-Control: private, no-store`). Slide items with `kind: "video"` carry this path as `video_url`.

Errors use the stable JSON envelope `{"error": {"code": "...", "message": "..."}}`.

### Admin Web UI (requires `LUMEN_ADMIN_PASSWORD`)
- `GET /` — household status dashboard (accounts, sync status, paired TVs, cache usage).
- `GET /logs/images?after=<seq>` — JSON feed behind the dashboard's live image transfer log.
- `GET|POST /login`, `POST /logout` — rate-limited password login with signed expiring `HttpOnly; SameSite=Lax` session cookie.
- `GET|POST /link` — linking page; `POST` links a Google Photos account.
- `POST /link/amazon` — link or relink an Amazon Photos account.
- `GET|POST /pair` — approve a TV pairing code.
- `GET /settings`, `POST /settings/accounts/{id}/resync-interval` — per-account resync frequency.
- `GET|POST /devices/{id}/accounts` — choose which accounts a TV displays.
- `POST /devices/{id}/revoke` — revoke a paired TV.
- `POST /accounts/{id}/unlink` — unlink an account and purge its metadata and cached images.
- `POST /sync` — trigger on-demand background sync for one or all accounts.

---

## Versioning & stability

Lumen TV follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Within a major version (all `1.x` releases), these surfaces are stable and
will not break:

- The TV HTTP API under `/v1` (`/v1/me`, `/v1/slideshow/*`, `/v1/albums`,
  `/v1/media/*`, `/v1/pair*`), including the `{"error": {"code", "message"}}`
  error envelope.
- The `lumen` CLI commands and flags documented in the CLI reference.
- `config.toml` keys and `LUMEN_*` environment variables (unknown TOML keys
  stay rejected).
- Existing databases: migrations are append-only and upgrade in place on
  startup. A `1.x` server always opens a database written by an earlier `1.x`
  release.

Explicitly **not** covered, and able to break in any release (including
patches):

- Upstream provider behaviour. Google Photos uses an unofficial mobile API
  and Amazon Photos uses browser session cookies; either provider can change
  endpoints or invalidate credentials at any time, forcing a re-link.
- Admin web UI page layout and non-`/v1` admin routes.
- Log output format and wording.

Breaking changes to a stable surface require a new major version (`2.0.0`).
See [CHANGELOG.md](CHANGELOG.md) for what changed in each release.

---

## Local Development

See [ARCHITECTURE.md](ARCHITECTURE.md) for the module map and design rules.

Requires Rust (edition 2024, tested with Rust 1.97+).

```sh
# Initialize local ./data directory
cargo run -- init

# Run the server locally (admin UI enabled)
LUMEN_ADMIN_PASSWORD=dev-password cargo run -- serve

# Run full test suite and clippy lints
cargo test
cargo clippy --all-targets
```

---

## Attribution

See [NOTICE](NOTICE) for third-party MIT attributions (`gotohp` and `google_photos_mobile_client` / `gpmc` by xob0t).

## License

Lumen TV is released under the [MIT License](LICENSE).
