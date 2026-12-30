# web-vault v2026.11.5 (the same as upstream dani-garcia/vaultwarden).
# To resolve/refresh this digest:
#   docker pull docker.io/vaultwarden/web-vault:v2026.11.5
#   docker image inspect --format "{{.RepoDigests}}" docker.io/vaultwarden/web-vault:v2026.11.5
# src/static/templates/scss/vaultwarden.scss.hbs hides what this server doesn't support, and has to
# match the version here.
FROM docker.io/vaultwarden/web-vault@sha256:a13b0237bd87c1bc141f4e6e13d9edd9cd228dc055fb3ffc6fd2bfaad15ebbd7 as vault

FROM lukemathwalker/cargo-chef:0.1.79-rust-1.100.1-slim-trixie AS planner
WORKDIR /plan

COPY ./src ./src
COPY ./migrations ./migrations
COPY ./build.rs ./
COPY ./Cargo.lock .
COPY ./Cargo.toml .

RUN cargo chef prepare --recipe-path recipe.json

FROM lukemathwalker/cargo-chef:0.1.79-rust-1.100.1-trixie AS builder

WORKDIR /build
RUN apt-get update && apt-get install cmake -y

COPY --from=planner /plan/recipe.json recipe.json

RUN cargo chef cook --release --recipe-path recipe.json -p vaultwarden

COPY ./src ./src
COPY ./migrations ./migrations
COPY ./build.rs ./
COPY ./Cargo.lock .
COPY ./Cargo.toml .

RUN cargo build --release -p vaultwarden && mv /build/target/release/vaultwarden /build/target/vaultwarden

FROM debian:trixie-slim
WORKDIR /runtime

COPY --from=builder /build/target/vaultwarden /runtime/vaultwarden
COPY --from=vault /web-vault /web-vault

RUN apt-get update && apt-get upgrade -y && apt-get install libssl3t64 ca-certificates -y && rm -rf /var/lib/apt/lists/*

ENTRYPOINT ["/runtime/vaultwarden"]