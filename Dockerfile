# syntax=docker/dockerfile:1

# Empty. For pull requests, CI puts compiled dependencies here.
FROM scratch AS build-cache

FROM node:26-slim AS frontend
WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend ./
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
COPY --from=frontend /app/frontend/dist ./frontend/dist
# Set by CI: version, and for pull requests no link-time optimization.
ARG BUILD_VERSION CARGO_PROFILE_RELEASE_LTO CARGO_PROFILE_RELEASE_CODEGEN_UNITS
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target,from=build-cache \
    target="$(uname -m)-unknown-linux-musl" \
    && cargo build --release --locked --target "$target" -p nuthatch \
    && cp "target/$target/release/nuthatch" /nuthatch

FROM scratch
COPY --from=server /nuthatch /nuthatch
USER 65532:65532
EXPOSE 8080
# Every answered change is saved: nothing to finish.
STOPSIGNAL SIGKILL
ENTRYPOINT ["/nuthatch"]
CMD ["serve"]
