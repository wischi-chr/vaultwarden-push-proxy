# syntax=docker/dockerfile:1

FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

# The binary is fully static and carries its own root certificates,
# so the final image contains nothing else.
FROM scratch
COPY --from=build /src/target/release/vaultwarden-push-proxy /vaultwarden-push-proxy
USER 65534:65534
EXPOSE 8080
ENTRYPOINT ["/vaultwarden-push-proxy"]
