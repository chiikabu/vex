FROM rust:1-bookworm AS builder
WORKDIR /app

COPY Cargo.toml Cargo.lock .env.example ./
COPY src ./src
RUN cargo build --release --locked --no-default-features

FROM debian:bookworm-slim
RUN useradd --system --no-create-home --uid 10001 vex
COPY --from=builder /app/target/release/vex /usr/local/bin/vex
USER vex

ENV PORT=8080 \
    TRUST_PROXY=true \
    LAN_DISABLE=true \
    HOST_DISABLE=true

EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/vex"]
