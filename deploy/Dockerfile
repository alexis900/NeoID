# syntax=docker/dockerfile:1

# Build the release binary. `sqlx::migrate!` embeds migrations, so the runtime
# image needs no filesystem access for them.
FROM rust:1.90-slim AS builder

WORKDIR /src

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY CHANGELOG.md ./
COPY crates ./crates
COPY migrations ./migrations
COPY xtask ./xtask

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p neoid-server \
    && cp target/release/neoid-server /usr/local/bin/neoid-server

# Runtime: distroless has a C library and CA roots but no shell or package
# manager. The binary runs as an unprivileged user with a read-only rootfs.
FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /usr/local/bin/neoid-server /usr/local/bin/neoid-server
# Named volume mount point for profile images, writable by the runtime user.
COPY --chown=65532:65532 deploy/avatars/.keep /data/avatars/.keep
COPY LICENSE /licenses/LICENSE

ENV NEOID_CONFIG=/etc/neoid/neoid.toml

USER nonroot:nonroot
EXPOSE 8080

# No shell in the image: the binary probes its own /healthz endpoint.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/usr/local/bin/neoid-server", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/neoid-server"]
CMD ["serve"]
