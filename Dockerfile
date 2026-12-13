# syntax=docker/dockerfile:1

FROM rust:1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS builder

WORKDIR /build

# Pre-compile dependencies in a cached layer before copying project sources.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && \
    printf 'fn main() {}\n' > src/main.rs && \
    printf '' > src/lib.rs && \
    cargo build --release --locked --bin lumen && \
    rm -rf src \
        target/release/lumen \
        target/release/deps/lumen* \
        target/release/deps/liblumen_tv* \
        target/release/.fingerprint/lumen-tv-*

# Copy application sources and compile-time embedded assets:
# - migrations/ (sqlx::migrate!)
# - templates/ (Askama HTML templates)
# - tests/fixtures/ (protobuf request templates embedded via include_bytes!)
COPY src ./src
COPY migrations ./migrations
COPY templates ./templates
COPY tests/fixtures ./tests/fixtures

# COPY preserves source mtimes, which predate the dummy-binary build above.
# Without this, Cargo's mtime fingerprint judges the dummy `fn main() {}`
# binary fresh and ships it (exits 0 instantly, no output). Touching every
# real input forces the local crates — and only they — to rebuild.
RUN find src migrations templates tests/fixtures -type f -exec touch {} + && \
    cargo build --release --locked --bin lumen && \
    strip /build/target/release/lumen && \
    /build/target/release/lumen --help | grep -q 'serve'

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --gid 10001 --system lumen && \
    useradd --uid 10001 --gid lumen --system --home-dir /data --no-create-home --shell /usr/sbin/nologin lumen && \
    mkdir -p /data/cache && \
    chown -R lumen:lumen /data

COPY --from=builder /build/target/release/lumen /usr/local/bin/lumen

ENV LUMEN_DATA_DIR=/data \
    LUMEN_CONFIG=/data/config.toml \
    LUMEN_BIND=0.0.0.0:8080 \
    RUST_LOG=info

VOLUME ["/data"]
EXPOSE 8080

USER lumen:lumen
WORKDIR /data

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/lumen", "healthcheck"]

STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/lumen"]
CMD ["serve"]
