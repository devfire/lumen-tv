# Request templates

`get_library_state.bin`, `get_library_page_init.bin`, `get_library_page.bin` are the
exact protobuf request bodies produced by gpmc (`gpmc/api.py`) for those three RPCs
with empty `sync_token`/`resume_token`. They contain no credentials or user data
(bearer goes in the `Authorization` header; tokens are the empty fields `1.6`/`1.4`).

The Rust code patches fields `1.4` (resume_token) / `1.6` (sync_token) inside the
top-level field `1` message at runtime (see the module docs in `../wire.rs`).
The release binary embeds these files with `include_bytes!`.

## Regeneration (only if gpmc's request shape changes)

In a scratch dir (never in this repo's environment):

```sh
python3 -m venv venv && venv/bin/pip install "bbpb>=1.4.2" requests rich
git clone https://github.com/xob0t/google_photos_mobile_client gpmc
# Stub Api._new_session to capture `data` instead of POSTing, stub _get_auth_token
# to return a fake bearer, then call get_library_state(""), get_library_page_init(""),
# get_library_page("", "") and write the captured bodies to the three files above.
```

Verify after regeneration: `cargo test` wire tests assert empty-token patching
reproduces each template byte-for-byte.
