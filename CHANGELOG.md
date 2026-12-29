# Changelog

All notable changes to Lumen TV are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) as
defined in the README's *Versioning & stability* section.

## [Unreleased]

## [1.0.0] - 2026-12-29

First stable release.

### Added

- Google Photos sync (resumable initial sync plus periodic delta sync) and
  Amazon Photos sync (resumable mark-and-sweep), per account, with optional
  per-account resync intervals or manual-only sync.
- Provider-neutral TV slideshow API (`/v1/me`, `/v1/slideshow/next|prev|peek`,
  `/v1/albums`) with deterministic, stateless per-device ordering, whole-library
  or per-album playback, and deduplication of duplicate media copies.
- Image proxy with a local disk cache: TTL, stale-if-error grace, negative
  caching, LRU eviction, and bounded prefetch. Google video streaming with
  `Range` support; Amazon videos are not shown.
- Device-code TV pairing (`/v1/pair`, `/v1/pair/poll`) with per-device account
  scoping, plus a household admin web UI for linking accounts, approving
  pairings, choosing per-TV accounts, and monitoring/triggering syncs.
- CLI: `init`, `serve`, `doctor`, `healthcheck`, `google link|sync|unlink`,
  `amazon link|sync|unlink`, `pair approve|list|set-accounts|revoke`, and
  `cache gc`. `lumen --version` reports the release version.
- Credentials encrypted at rest (ChaCha20-Poly1305) under a master key from
  `LUMEN_SECRET_KEY` or `<data_dir>/secret.key`; TVs never see provider tokens,
  cookies, or upstream URLs.
- Docker Compose deployment pulling `ghcr.io/devfire/lumen-tv:1.0.0`, with a
  non-root runtime image and a `lumen healthcheck` container healthcheck.

### Upgrading

- There is no prior stable release to upgrade from. Existing pre-1.0 databases
  upgrade in place: migrations are append-only and run automatically on
  `lumen serve` / `lumen init`. Back up `/data` (including `secret.key`, if
  used) before upgrading, as with any release.

[Unreleased]: https://github.com/devfire/lumen-tv/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/devfire/lumen-tv/releases/tag/v1.0.0
