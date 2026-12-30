FROM rust:1-slim-bookworm AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && echo 'fn main() {}' > src/main.rs && echo '' > src/lib.rs \
    && cargo build --release \
    && rm -rf src

COPY src ./src
RUN touch src/main.rs src/lib.rs && cargo build --release --bin clankernet

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 65532 clankernet || true \
    && useradd -u 65532 -g 65532 -M -s /usr/sbin/nologin clankernet || true

COPY --from=builder /app/target/release/clankernet /usr/local/bin/clankernet

ENV PORT=8080
EXPOSE 8080

CMD ["/usr/local/bin/clankernet", "serve"]
