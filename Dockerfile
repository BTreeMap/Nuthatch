# syntax=docker/dockerfile:1

FROM node:26-slim AS web
WORKDIR /app/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY icon /app/icon
COPY web ./
RUN npm run build

FROM rust:1.100.1-slim-trixie AS server
RUN apt-get update \
    && apt-get install -y --no-install-recommends musl-tools \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY rust-toolchain.toml ./
RUN rustup target add "$(uname -m)-unknown-linux-musl"
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY --from=web /app/web/dist ./web/dist
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    target="$(uname -m)-unknown-linux-musl" \
    && cargo build --release --locked --target "$target" -p nuthatch \
    && mkdir -p /rootfs/data \
    && cp "target/$target/release/nuthatch" /rootfs/nuthatch \
    && chown 65532:65532 /rootfs/data

FROM scratch
COPY --from=server --chown=65532:65532 /rootfs /
USER 65532:65532
VOLUME /data
EXPOSE 8080
# Every answered change is on disk already, so there is nothing to finish before stopping.
STOPSIGNAL SIGKILL
ENTRYPOINT ["/nuthatch"]
CMD ["serve"]
