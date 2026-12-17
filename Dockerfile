# syntax=docker/dockerfile:1

FROM --platform=linux/amd64 rust:1-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /src

# Cache dependencies first
COPY Cargo.toml Cargo.lock* ./
RUN mkdir -p src && echo "fn main() {}" > src/main.rs \
    && cargo build --release --target x86_64-unknown-linux-musl \
    && rm -rf src

# Build release binary
COPY src ./src
RUN touch src/main.rs \
    && cargo build --release --target x86_64-unknown-linux-musl

FROM --platform=linux/amd64 gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /src/target/x86_64-unknown-linux-musl/release/canopy /usr/local/bin/canopy
ENV CANOPY_HOST=0.0.0.0
ENV CANOPY_PORT=3002
EXPOSE 3002
ENTRYPOINT ["/usr/local/bin/canopy"]
