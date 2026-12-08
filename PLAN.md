# Lumen TV — Rust backend proxy (v2)

> v2 changes from v1 review: spike-first ordering; cache drops tee-streaming for
> download-then-serve; sync state is an explicit enum persisted transactionally per
> page; slideshow order is deterministic (no playlist table); wire format uses a
> generic protobuf codec + template patching instead of a full prost transcription
> (rationale in §Proto strategy); auth/web hardening and resilience bounds specified.
> Items cut: provider registry, `device_playlists` table. (`dedup_key` was cut in v2, then reinstated — see Spike findings.)

## Context
Google shut down the Photos Library/Picker paths we would have needed, so an Android TV slideshow app can't talk to Google directly. We're building a **self-hosted, single-household Rust backend** that:
- holds the Google credentials (TV never sees any Google token),
- syncs the photo library using the reverse-engineered Google Photos *mobile* API,
- proxies image bytes to the TV through a **local disk cache with TTL** (so "go back" and replays are instant and survive Google hiccups),
- exposes a provider-neutral API so Amazon Photos / Flickr can be added later as new providers without TV changes.

v1 scope: whole-library photo slideshow. No albums, no video, no favorites filters. TV client is a separate plan. (Albums added later as a backend extension — see Step 8.)

Repo today: empty crate (`Cargo.toml`, edition 2024, `src/main.rs` hello world) + spike (see Step 0).

Threat model (explicit): trusted LAN, plain HTTP, device/admin credentials are bearer-equivalent on the LAN. **Never port-forward this service.** Use a dedicated Google account where practical — the unofficial API can trigger `NeedsBrowser`/blocks.

## Reference sources (MIT, both by xob0t — add attribution in `NOTICE`)
- **gotohp** (Go, upload-only) — auth flow: `core/googleauth.go` (EmbeddedSetup `oauth_token` → master token; constants: `android.clients.google.com/auth`, `service=ac2dm`, sigs, form fields), `core/api.go` `getAuthToken`/`BearerToken` (master → bearer at `android.googleapis.com/auth`). Token binding (`lstBindingKeyAlias`/`tokenbinding.go`) only applies to credentials carrying `token_binding_alias`; EmbeddedSetup-derived creds don't — not supported.
- **gpmc** `github.com/xob0t/google_photos_mobile_client` (Python) — read side, which gotohp lacks:
  - `gpmc/api.py`: `_get_auth_token`, `get_library_state`, `get_library_page_init`, `get_library_page` (all POST to `photosdata-pa.googleapis.com/6439526531001121323/18047484249733410717` with `application/x-protobuf`, headers `x-goog-ext-173412678-bin: CgcIAhClARgC`, `x-goog-ext-174067345-bin: CgIIAg==`, Photos UA), `get_thumbnail` (`ap2.googleusercontent.com/gpa/{media_key}=k-sg-w…-h…-rj-no[-iv{content_version}]`).
  - `gpmc/client.py`: `update_cache`/`_cache_init`/`_cache_update`/`_process_pages[_init]`/`_should_trigger_next_sync` (response field `1.7 == 2` ⇒ another cycle; unchanged sync_token across cycles ⇒ `SyncCycleError`; max 10 cycles) — init (resume_token paging) then delta (sync_token) algorithm.
  - `gpmc/db_update_parser.py` `parse_db_update`/`_parse_media_item` — response paths: root `1.1`=resume_token, `1.2`=media items (repeated), `1.6`=sync_token, `1.9`=deletions (`1.1`=type==1, `1.2.1`=media_key); item field map (item `1`=media_key, `2`=details {`4` name, `7` utc_ts, `8` tz_offset, `10` size, `13.1` dedup hash, `16.3` trash_ts, `26` content_version, `29.1` archived, `31.1` favorite, `35.2/35.3` quota/orig-quality, `39.1` locked}, `5`=type/photo {`5.1` type, `5.2.1.1` remote_url, `5.2.1.9.{1,2}` w/h}/video, `17`=location {`17.1.{1,2}` lat/lon fixed32×1e-7, `17.5.2.1` name}).

## Proto strategy (decision, from spike evidence)
gpmc has **no complete response typedef**: `LIB_STATE_RESPONSE_FIX` only pins one nested field to `string`; blackboxprotobuf infers everything else. A prost transcription would therefore encode guesses, not ground truth. And the three library requests are ~1 KB static templates (typedefs total 2,214 lines) differing only in token fields `1.4` (resume) / `1.6` (sync).

Therefore:
- **Requests**: committed template fixtures generated once from gpmc (`tests/fixtures/get_library_{state,page_init,page}.bin`, empty tokens; regeneration script documented in fixture README), patched at runtime by a generic wire codec (decode top two levels → replace token field bytes → re-encode). Golden test: patching with empty token reproduces the fixture byte-for-byte; patching with a known token is asserted field-exact.
- **Responses**: generic wire decoder (wire types 0/1/2/5 only, depth ≤ 8, length-checked, never panics on truncation) into a field tree, then a typed extractor implementing exactly `db_update_parser.py`'s paths. Unknown fields ignored by construction.
- No `prost`/`protoc` dependency. Revisit only if a future RPC needs typed request *construction* beyond token patching.
## Spike findings (live account, verified)
- **Step 0 gate PASSED**: master→bearer→library decode works from Rust; first 3 pages = 927+853+778 items, 0 skipped, resume/sync tokens present, thumbnail fetch returns JPEG 200. Full init will need many pages (~800–900 items/page).
- **Timestamps are milliseconds**: `utc_timestamp` is ms-since-epoch; `tz_offset` is also ms (e.g. `-18000000` = UTC−5, `32400000` = UTC+9). Local taken time = utc + tz_offset. Store both raw; convert at the edge.
- **Type field**: `type=1` items carry photo filenames/dimensions; `type=2` items (720×1280, no filename in sample) are treated as non-photo (video) until confirmed — v1 slideshow selects `type=1` only.
- **Duplicates are real, large, and solved by `dedup_key` (DECIDED)**: over 5 pages (3,558 items fetched): 1,046 duplicate groups, 1,343 extra copies (**38% of the fetched library is duplicate copies**), and the `dedup_key` group count exactly matches the `same(file_name,size,utc_timestamp)` group count (1,046 = 1,046), i.e. `dedup_key` groups precisely the visible copies. `is_canonical` does **not**: 2,730 items (77%) are non-canonical, far exceeding the 1,343 duplicate extras, so canonical filtering would delete most of the library — canonical is at most a tiebreaker, never a filter. **Decision: `dedup_key` column reinstated.** Slideshow eligibility: photos (`type=1`), not trashed/archived/locked, **one representative per `(account_id, dedup_key)` group**, chosen deterministically: non-trashed first, then highest `content_version`, then highest resolution, then lowest `id`. Sync test must assert representative count equals unique-dedup count. Also observed: 575/3,558 items (16%) trashed — the trashed filter matters as much as dedup.
- `location_name` was `None` on all sampled items — either the `17.5.2.1` path is incomplete or the library lacks place names; GPS (`17.1.*`) not yet extracted. v1 treats location as best-effort.
- Google auth errors arrive as non-2xx (403) **with** `Error=BadAuthentication` in the body — error mapping must parse the body regardless of status (implemented in spike, carry into `google/auth.rs`).
- **`oauth_token` cookie is single-use** (confirmed: replaying the consumed cookie returns `BadAuthentication`). Production link flow must exchange it exactly once and persist the master token immediately; on exchange failure the user must fetch a fresh cookie — never retry the same one. (Spike now caches the exchanged credential in a 0600 `.spike-state` file to avoid repeating the cookie dance during development.)


## Auth model
1. **Link** (phone/laptop web page): user signs in at `accounts.google.com/EmbeddedSetup`, copies `oauth_token` cookie, pastes it. Server POSTs to `https://android.clients.google.com/auth` (`service=ac2dm`, fields per gotohp `exchangeEmbeddedSetupToken`, generated once-per-account `androidId` — persisted with the account, never regenerated per relink) → **master token + email**. Validate by minting a bearer token.
2. **Master token** stored encrypted at rest (ChaCha20-Poly1305): per-record random 12-byte nonce stored alongside ciphertext, AAD = `account_id|provider`, 1-byte key-version prefix for rotation. Key from `LUMEN_SECRET_KEY` env or key file (0600, generated by `lumen init` if absent). Lost key ⇒ relink; say so in README. Secret types: redacted `Debug`, no `Clone`/`Serialize` beyond necessity.
3. **Bearer token** minted on demand at `https://android.googleapis.com/auth` (fields per gotohp `buildGooglePhotosCredential`: `service=oauth2:openid …mobileapps.native …photos.native`, `app/callerPkg=com.google.android.apps.photos`, Photos sig, `Token`=master, `Email`, `androidId`, header `device: <androidId>`), cached in memory per account until `Expiry`; refresh is **single-flight per account** (mutex + double-checked expiry) so concurrent fetches mint once; on 401 refresh once, then fail. `BadAuthentication`/`NeedsBrowser` → mark account `needs_relink`. No redirects followed on auth endpoints (`Policy::none()`), response bodies capped (64 KiB auth, 32 MiB library).
4. **TV pairing** (device-code style): TV `POST /v1/pair` → `{device_code, user_code, verify_url, expires_in}` (device_code 32 random bytes, only SHA-256 stored; user_code 8 chars unambiguous alphabet, hashed or attempt-limited: ≤5 attempts/pairing, 10 min expiry, single-use approval), shows QR + code; user approves on web page; TV polls `POST /v1/pair/poll` (rate-limited) → opaque device token (32 random bytes; only SHA-256 stored). TV sends `Authorization: Bearer <device token>`. Device tokens compared via stored hash lookup.
5. **Web admin** protected by `LUMEN_ADMIN_PASSWORD`: constant-time compare, session cookie `HttpOnly; SameSite=Lax` (signed, expiring), CSRF token on all mutating POSTs (link, approve, sync trigger). Login rate-limited.

## Architecture (single crate, modules)
```
src/
  main.rs            CLI (clap): `serve`, `google link --oauth-token`, `google sync`, `cache gc`
  config.rs          TOML + env overlay (toml + serde; figment only if it earns it)
  error.rs           AppError -> axum response; stable TV error envelope {error:{code,message}}
  crypto.rs          secret encryption (versioned), token gen/hash
  db/mod.rs          sqlx SQLite pool + migrations/ (accounts, media_items, sync_state, devices,
                     pairings, cache_entries) — WAL, foreign_keys, busy_timeout; write pool = 1 conn
  providers/
    mod.rs           trait PhotoProvider + ProviderKind enum (no registry until 2nd provider)
    google/
      mod.rs         impl PhotoProvider for GooglePhotos
      auth.rs        oauth_token→master, master→bearer (single-flight cache)
      wire.rs        generic protobuf codec (decode/patch/encode) + request templates
      api.rs         HTTP calls: library state/page(init), thumbnail fetch; headers/UA from gpmc
      parse.rs       response field-tree -> MediaItem extractor (db_update_parser paths)
      sync.rs        init+delta sync loop (see Sync state machine), item mapping
  sync_worker.rs     periodic background sync per account (default 30 min + jitter) + on-demand trigger;
                     per-account lock; CancellationToken + JoinSet graceful shutdown
  cache.rs           disk image cache — download-then-serve (see Image cache)
  slideshow.rs       deterministic per-device order: seed + offset (see Slideshow)
  http/
    mod.rs           router, tracing, auth extractors (DeviceAuth, AdminSession), /healthz, /readyz
    tv.rs            TV API
    pair.rs          pairing endpoints
    web.rs           askama pages: login, link Google account, approve TV, status
templates/           askama HTML (minimal, phone-friendly)
tests/fixtures/      get_library_*.bin request templates (+ README w/ regeneration), proto response fixtures
```

### Provider trait (provider-neutral core)
```rust
#[async_trait]
trait PhotoProvider: Send + Sync {
    fn kind(&self) -> ProviderKind;
    /// Sync writes incrementally through `sink` (one call per page, transactional with
    /// state advance in the caller). Never returns a whole-library batch.
    async fn sync_page_stream(&self, acct: &Account, state: &SyncState, sink: &dyn SyncSink) -> Result<SyncOutcome>;
    async fn fetch_image(&self, acct: &Account, item: &MediaRef, size: SizeBucket, out: &mut (dyn AsyncWrite + Send + Unpin)) -> Result<FetchMeta>; // streams to writer, caller enforces cap
}
```
Linking stays provider-specific (Google's cookie flow lives in `google/` + its web page); core tables store `provider`, `provider_item_key`, opaque `provider_state` JSON so new providers need no schema changes.

### Sync state machine (replaces v1's token+bool columns)
```rust
enum SyncState {
    Uninitialized,
    Initializing { resume_token: String },   // init paging in progress
    Ready { sync_token: String },            // delta-capable
    NeedsResync,                             // token rejected/stale -> re-init
}
```
Persisted as `(status TEXT, sync_token TEXT, resume_token TEXT)` in `sync_state`. **Each fetched page's upserts/deletes + state advance commit in one SQLite transaction** — crash mid-sync resumes exactly at the last committed page. Guards (from gpmc `client.py`, made explicit): max 10 delta cycles per run; abort with `SyncCycleError`-equivalent if sync_token unchanged across a cycle that claims more data (`1.7 == 2`); abort if a resume_token repeats within paging; max pages/run cap. Deletions applied from `1.9` entries in the same transaction.

### Data model (key columns)
- `accounts(id, provider, display_name/email, secret_enc, android_id, status, created_at)` — `android_id` Google-specific but harmless as nullable column; status `ok|syncing|needs_relink`.
- `media_items(id, account_id, provider_key, dedup_key, kind, width, height, taken_at, tz_offset, content_version, location_name, is_trashed, is_archived, is_locked, updated_at)` — `UNIQUE(account_id, provider_key)`, index on `(account_id, dedup_key)` for representative selection. v1 slideshow selects photos, not trashed/locked/archived, one per dedup group (see Spike findings).
- `sync_state(account_id PK, status, sync_token, resume_token, last_sync_at, last_error)`
- `devices(id, name, token_hash UNIQUE, created_at, last_seen)`, `device_accounts(device_id, account_id)`; devices also carry `slideshow_seed` (see Slideshow).
- `pairings(device_code_hash, user_code_hash, attempts, expires_at, approved_device_id)`
- `cache_entries(key PK, path, bytes, content_type, etag, fetched_at, last_access)` — no `device_playlists` table.

## Slideshow (deterministic, stateless position)
Order = deterministic shuffle defined by per-device `seed` (random u64 at pairing) over eligible items: `ORDER BY hash(seed, media_item_id), media_item_id` (SQLite: register a small `lumen_hash` scalar function, or order by a persisted per-item random `shuffle_key` XOR-rotated by seed — decide in implementation; must be stable across runs and uniform enough for photos). `next/prev/peek` are pure offset queries: request carries `position` (or opaque cursor encoding it), response returns new `position`. Deleted/trashed items vanish naturally; new items join on seed-cycle wrap (when offset ≥ count, wrap to 0 — optionally re-seed per cycle via `cycle` counter in cursor). No server-side mutable position ⇒ TV retries are idempotent, concurrent calls can't race, `prev` = position−1. `size` param only affects `image_url`, not ordering.

## TV API (JSON, `/v1`, device-token auth)
- `GET /v1/me` → device name, linked accounts + status (`ok|syncing|needs_relink`), item count.
- `GET /v1/slideshow/next?position=N&size=1080p` / `.../prev` / `GET /v1/slideshow/peek?position=N&n=3` (`n` capped ≤ 8 server-side) → `{position, item:{id, width, height, taken_at, location, image_url}}`.
- `GET /v1/media/{id}/image?size=720p|1080p|4k` → JPEG bytes from cache or Google. Sizes are **fixed buckets** to maximise cache hits. Headers: `ETag`, `Cache-Control: private, max-age=…`, `X-Cache: HIT|MISS|STALE`.
- Errors: stable envelope `{error:{code,message}}` with codes TV can act on (`needs_relink`, `not_found`, `unauthorized`, …).
- Image URLs are backend URLs only; TV never sees Google URLs/tokens.
- Health: `GET /healthz` (process only, no deps), `GET /readyz` (DB reachable, not draining).

## Image cache — read-through, download-then-serve (in-process)
`GET /v1/media/{id}/image` is the only cacheable route; the provider's `fetch_image` is the origin. Providers know nothing about caching.

`cache.rs` exposes `PassThroughCache::get_or_fetch(key) -> Result<PathBuf>` (committed file path; handler serves the file):
- **Hash**: key = `sha256(account_id|provider|item_key|content_version|bucket)` (account included: item keys are per-library). Bucket normalizes variants.
- **HIT** (fresh, age < `ttl`): serve file. `last_access` bump throttled (≤1 write/hour/entry; LRU is approximate by design).
- **MISS / expired**: single-flight per key — first caller spawns a **cache-owned task** (not tied to any request future, so client disconnects can't cancel it) that streams origin → temp file with a **hard byte cap (64 MiB) and `image/*` content-type check**; on complete+success, atomic rename + `cache_entries` insert, then all waiters serve the file. Partial/failed/oversize downloads are discarded, never cached. Crash between rename and DB insert ⇒ orphan file, reaped by janitor; DB row with missing file ⇒ treated as MISS, row deleted.
- **Grace / stale-if-error**: entries past `ttl` but within `grace` (default 30d) are served if the origin fails. Past `ttl` with healthy origin → refetch; past `ttl` serving stale immediately + background revalidation (stale-while-revalidate) is allowed so a slow Google never hangs slideshow advance.
- **Negative caching**: origin 404 cached briefly (`neg_ttl` 10 min, in-memory or `cache_entries` row with no file).
- **Storage**: file at `data/cache/ab/cd/<key>.jpg`, row in `cache_entries`.
- **Eviction**: `cache.max_bytes` (default 2 GiB); janitor every 10 min (and on-demand via `cache gc` CLI) removes entries past `ttl+grace`, then LRU-evicts over cap. Evicting an open file is safe on Linux (unlink while fd open).
- **Downstream HTTP semantics**: `ETag` (= key), `Cache-Control: private, max-age=<ttl>`, `Age`, `X-Cache: HIT|MISS|STALE`; `If-None-Match` → 304. A real Varnish/nginx could be dropped in front later with zero code change.
- **Prefetch**: after `next`, fire `get_or_fetch` for next 2–3 items at the device's last bucket — bounded (semaphore 2), fire-and-forget, never blocks the response.
- Config: `cache.ttl` (7d), `cache.grace` (30d), `cache.neg_ttl` (10m), `cache.max_bytes` (2 GiB), `cache.max_object_bytes` (64 MiB).
- Resilience defaults for all Google calls: connect timeout 5s, total 30s; retry only idempotent reads, jittered exponential backoff with overall deadline, honour `Retry-After`; exactly one retry layer (ours — disable reqwest-level retries).

Why not literal Varnish: the origin still has to be our Rust service (bearer minting, media-key → Google URL), so Varnish would only add a container in front of a cache-friendly endpoint. In-process gives us grace-on-Google-failure and prefetch for free. The headers above keep the door open.

## Implementation order
0. **Spike** (throwaway `src/bin/spike.rs`): `oauth_token` (env/arg) → master → bearer → `get_library_state` with template fixture → generic decode → print first items (media_key, name, w/h, timestamps, flags). Commit fixtures generated from gpmc. **Gate: do not proceed until a real account decodes.** Fixture regeneration: `python -I` scratch venv with `bbpb`+gpmc, stub session, capture `encode_message` output (see `tests/fixtures/README.md`).
1. **Skeleton** ✅ (done): deps (axum, tokio, reqwest[rustls,gzip], sqlx[sqlite,migrate], serde, clap, toml, tracing, thiserror/anyhow, askama, chacha20poly1305, sha2, rand/getrandom, base64, async-trait, subtle, secrecy), config, error, db + migrations, `.gitignore` additions (`/data`). sqlx: **runtime-checked queries** (documented in `src/db/mod.rs`; builds never need a live DB or sqlx-cli). CLI: `lumen init` / `lumen doctor`. `[profile.release] overflow-checks = true`, clippy lints warn-first in `Cargo.toml`.
2. **Google auth** [done] (`providers/google/auth.rs`, `db/accounts.rs`) + CLI `google link --oauth-token|LUMEN_OAUTH_TOKEN` -> stores encrypted account (nonce/AAD/android_id per §Auth), validates by minting a bearer, prints email. Typed `AuthError` (`BadAuthentication`/`NeedsBrowser` -> `needs_relink`); bearer cache is mutex single-flight with 60s expiry skew; auth bodies capped 64 KiB, redirects off, no retries (cookie is single-use). Wiremock tests cover success, `BadAuthentication`, `NeedsBrowser`, redirect-not-followed, oversize body, concurrent mint-once and expired remint.
3. **Library sync** [done] (`google/wire.rs`, `api.rs`, `parse.rs`, `sync.rs`, `db/sync.rs`) + CLI `google sync` printing counts. Sync state machine + per-page transactions + cycle guards (10 cycles / 1,000 pages per run, repeated resume token aborts, unchanged sync token with `trigger_next` aborts); 401 -> bearer refresh once -> retry once. Verified live: init sync of 165,785 items (160,721 photos) resumed across runs to `ready`; delta run advances the sync token with 0 changes.
4. **Cache + image fetch** [done] (`cache.rs`, `providers/google/mod.rs`, `api.rs`, `http/mod.rs`, `http/tv.rs`, `db/cache.rs`, `db/media.rs`) + CLI `cache gc` + CLI-free HTTP tests (`tests/image_http.rs`). Read-through download-then-serve disk cache (`ab/cd/<sha256>.jpg` + `cache_entries`), cache-owned single-flight fetch (leader-disconnect safe), `CappedWriter` + `image/*` (non-SVG) validation, grace stale-if-error, negative 404 caching, throttled `last_access` touch, bounded prefetch semaphore (2), GC (expired, missing-file, LRU over `max_bytes`, orphan/tmp reaping), and idempotent thumbnail GET retries with jittered backoff, `Retry-After`, and overall deadline. HTTP endpoint serves `ETag`, `Cache-Control`, `Age`, `X-Cache`, `X-Content-Type-Options: nosniff`, and `If-None-Match` -> 304, plus `/healthz` and `/readyz`.
5. **Pairing + device auth + TV API + slideshow** [done] (`db/devices.rs`, `db/media.rs`, `slideshow.rs`, `http/pair.rs`, `http/mod.rs`, `http/tv.rs`, `main.rs`, `tests/tv_api_http.rs`). Device-code pairing (`POST /v1/pair`, `POST /v1/pair/poll`, hash-only storage, 31-char unambiguous `XXXX-XXXX` user code, 10m expiry, single-use approval + claim, 5-attempt brute-force lockout, clock-injected rate limiting with `429` + `Retry-After`), `DeviceAuth` bearer extractor + account scoping on `/v1/media/{id}/image`, `GET /v1/me`, deterministic per-device seeded slideshow (`GET /v1/slideshow/{next,prev,peek}` with dedup representative selection, O(N) `select_nth_unstable`, wrap-around, `n <= 8` server cap, bounded prefetch on `next`), plus `lumen serve` and `lumen pair approve` CLI commands.
6. **Web pages + background sync worker** [done] (`src/http/web.rs`, `templates/*.html`, `src/sync_worker.rs`, `src/crypto.rs`, `src/http/mod.rs`, `src/main.rs`, `tests/web_admin_and_sync_http.rs`). Fail-closed admin web UI when `LUMEN_ADMIN_PASSWORD` is unset (`503`); keyed fixed-length HMAC constant-time password check; domain-separated HMAC-SHA256 signed expiring `lumen_session` cookie (`HttpOnly; SameSite=Lax`, auto-invalidated on password rotation); sliding-window login rate limiter (`429` + `Retry-After`); per-session 256-bit CSRF token, strict form field allowlists, 16 KiB body cap, closed `next`/flash allowlists, strict CSP + `nosniff` + `DENY` + `no-store`, and Askama auto-escaped mobile-friendly pages (`/login`, `/logout`, `/` status, `/link` Google account, `/pair` TV approval, `/sync` on-demand trigger). `SyncWorker` adds per-account async locks, bounded concurrency semaphore (permit acquired before spawn), injectable jittered periodic sync, periodic 10m cache janitor, page-boundary sync cancellation, and `CancellationToken` + `JoinSet` graceful shutdown drained alongside HTTP + cache under `shutdown_drain_timeout` after flipping `/readyz`.
7. **Containerization, docs, and attribution** [done] (`Dockerfile`, `.dockerignore`, `compose.yaml`, `.env.example`, `README.md`, `NOTICE`, `.gitignore`). Multi-stage Rust 2024 + Debian Bookworm-slim `Dockerfile` (non-root `10001:10001`, `/data` volume, `LUMEN_DATA_DIR`/`LUMEN_CONFIG`/`LUMEN_BIND` defaults, `/readyz` healthcheck, `SIGTERM` graceful stop); hardened `compose.yaml` (`lumen-data:/data`, `LUMEN_SECRET_KEY`/`LUMEN_ADMIN_PASSWORD` env vars, `stop_grace_period: 20s`, `cap_drop: [ALL]`, `no-new-privileges:true`); `README.md` with threat model, lost-key warning, Docker quick start, desktop-browser `EmbeddedSetup` `oauth_token` linking guide, TV pairing + `curl` smoke check, config/CLI/API reference; `NOTICE` with full MIT attributions for `gotohp` and `gpmc` by xob0t.

8. **Albums (backend extension)** [done] (`providers/google/parse.rs`, `migrations/20261207000006_albums.sql`, `db/albums.rs`, `db/sync.rs`, `db/media.rs`, `slideshow.rs`, `http/tv.rs`, `tests/tv_api_http.rs`). Spike-verified live (2026-12-07): collections already arrive in the library sync payload at page field `3` (`1` key, `2.5` title, `2.7` provider count, `2.8` type) and album membership is media-item copies whose `details.1.1` points at the collection (proven by a controlled `create_album` write + delta). Collections are parsed per page, upserted into `albums` in the same per-page transaction, stamped with `sync_generation`, and swept on full resync; `media_items.collection_key` stores each copy's collection. `GET /v1/albums` lists device-visible albums with slideshow-visible (eligible, deduplicated) counts and a cover image URL; `GET /v1/slideshow/{next,prev,peek}` accept `album_id` (unknown/unlinked -> `404`). Auto-generated collections (trips, dates) are included alongside user albums; filtering them is a TV-client concern. Whole-library behavior is unchanged.

## Risks
- Unofficial API: Google can change RPC ids/field numbers or block the auth flow anytime. Mitigation: all Google-specific logic isolated in `providers/google/`, golden/template tests, clear `last_error`/`needs_relink` status surfaced to TV, generic decoder tolerates unknown fields.
- Media-key ambiguity (gpmc issue #80): raw key bytes can parse as a submessage. Our extractor reads field `1` as length-delimited bytes → UTF-8, same net effect as gpmc's typedef pin; a non-UTF-8 key is a parse error for that item, logged and skipped, never a panic.
- Cookie step is awkward on a phone; README/web page will recommend a laptop browser (DevTools → Application → Cookies → `oauth_token`).

## Verification
- `cargo test`:
  - auth: wiremock for both `/auth` endpoints — success, `BadAuthentication`, redirect not followed, bearer expiry refresh, concurrent refresh mints once.
  - wire: template patch round-trip (empty token ⇒ byte-identical fixture; known token ⇒ field-exact); response fixture decodes into expected `MediaItem`s; **every truncated prefix of every fixture errors, never panics**.
  - sync: crash-resume (kill between pages ⇒ resume completes, no duplicates — page+state transaction), unchanged-sync-token cycle abort, repeated-resume-token abort.
  - cache: HIT/MISS, TTL expiry → refetch, grace (origin errors → STALE served), failed/partial/oversize origin not cached, negative cache, LRU eviction over cap, coalescing (one origin call for N concurrent gets), leader-disconnect doesn't cancel fetch, `If-None-Match` → 304.
  - HTTP: `FakeProvider` + in-memory SQLite, `tower::ServiceExt::oneshot` — pairing flow end to end (expiry, single-use, brute-force attempts rejected), `next`/`prev`/`peek` positions incl. deleted-item skip and wrap, image MISS then HIT, unauthorized device rejected.
- Manual with a real account:
  1. `cargo run --bin spike` (Step 0 gate) → items printed match Photos library.
  2. `cargo run -- google link --oauth-token <cookie>` → prints email.
  3. `cargo run -- google sync` → item count matches roughly what Photos shows.
  4. `cargo run -- serve`; `curl -X POST :8080/v1/pair`; approve code via web page; poll for device token.
  5. `curl -H "Authorization: Bearer $T" ":8080/v1/slideshow/next?size=1080p"` then fetch `image_url` → `X-Cache: MISS`; re-fetch → `X-Cache: HIT`; open the JPEG to eyeball it.
  6. Set `cache.ttl=60s`, run `cargo run -- cache gc`, confirm eviction and next fetch is a MISS.
