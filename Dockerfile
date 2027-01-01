# syntax=docker/dockerfile:1

FROM rust:1.101-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY migrations ./migrations
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --home-dir /app scim
WORKDIR /app
COPY --from=builder /src/target/release/scim-server /usr/local/bin/scim-server
USER scim
EXPOSE 8080
ENV BIND_ADDR=0.0.0.0:8080
ENV LOG_FORMAT=json
ENTRYPOINT ["/usr/local/bin/scim-server"]
CMD ["serve"]
