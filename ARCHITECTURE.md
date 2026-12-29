# Architecture

Lumen TV is a single Rust crate. Each module's `//!` docs carry its design
notes; this file maps the modules and records the rules that span them.

## Modules

| Path | Owns |
| --- | --- |
| `src/main.rs`, `src/cli/` | The `lumen` CLI, where concrete parts are wired together |
| `src/config.rs` | Defaults, TOML file and environment overlay |
| `src/crypto.rs` | Credential encryption, secret wrappers, token generation and hashing |
| `src/model.rs` | Library types shared by providers and storage |
| `src/db/`, `migrations/` | SQLite persistence (runtime-checked sqlx queries) |
| `src/providers/` | Provider-neutral ports, sync lifecycle and the HTTP retry layer |
| `src/providers/google/`, `src/providers/amazon/` | Everything specific to one upstream |
| `src/sync_worker.rs` | Periodic and on-demand sync, cache janitor |
| `src/cache.rs` | Disk image cache |
| `src/slideshow.rs`, `src/slideshow/` | Slideshow ordering and its caches |
| `src/http/`, `templates/` | TV API, pairing and admin web UI |

## Rules that span modules

- **TVs see only this server.** Provider credentials, tokens and URLs never
  reach a client. Image and video bytes are proxied.
- **One eligibility rule.** Slideshow, media serving, cache GC and sync-time
  purging all go through `is_slideshow_eligible` or its SQL twin in
  `db/media.rs`.
- **A sync page is atomic.** Its upserts, deletions and state advance commit in
  one transaction, so an interrupted sync resumes at the last committed page.
- **Deletion needs proof.** A full resync sweeps unseen items only after a
  complete listing; Amazon's offset paging additionally requires that the
  listing did not shift.
- **No server-side slideshow cursor.** Order is a hash of the device seed and
  item ID, and the TV sends its position, so retries are harmless.
- **Download, then serve.** The image cache commits a complete, validated file
  before serving it. Its fetch task outlives the request that started it.
- **One retry layer.** `providers/http.rs` retries for every provider client,
  bounded by an overall deadline; reqwest does not retry underneath it.
- **Migrations are append-only.** sqlx checksums applied files, so editing one,
  comments included, stops existing databases from opening.

## Google protocol

The Google Photos mobile API is unofficial and can change without notice, which
is why its wire knowledge stays under `providers/google/`. Protocol details come
from the projects credited in [NOTICE](NOTICE). Requests are captured templates
([`providers/google/templates/`](src/providers/google/templates/README.md))
patched by a small generic protobuf codec, and responses are decoded generically.

## Threat model

A trusted home LAN over plain HTTP. See the warnings in the
[README](README.md#threat-model--important-warnings) before deploying.
