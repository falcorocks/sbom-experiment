FROM rust:1-bookworm AS builder
RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl-dev pkg-config openssl

ARG WITNESS_VERSION=0.10.2
ADD https://github.com/in-toto/witness/releases/download/v${WITNESS_VERSION}/witness_${WITNESS_VERSION}_linux_amd64.tar.gz /tmp/witness.tar.gz
RUN tar -xzf /tmp/witness.tar.gz -C /usr/local/bin witness && rm /tmp/witness.tar.gz

RUN openssl genpkey -algorithm ed25519 -outform PEM -out /tmp/witness-key.pem && \
    openssl pkey -in /tmp/witness-key.pem -pubout > /tmp/witness-pub.pem

WORKDIR /src
COPY .git .git
COPY rust-app/Cargo.toml rust-app/Cargo.toml
COPY rust-app/src/ rust-app/src/
WORKDIR /src/rust-app
RUN witness run \
    --step build \
    --signer-file-key-path /tmp/witness-key.pem \
    -o /tmp/build-attestation.json \
    -- \
    cargo build --release

FROM chainguard/glibc-dynamic:latest
COPY --from=builder /usr/lib/x86_64-linux-gnu/libssl.so.3 /usr/lib/libssl.so.3
COPY --from=builder /usr/lib/x86_64-linux-gnu/libcrypto.so.3 /usr/lib/libcrypto.so.3
COPY --from=builder /src/rust-app/target/release/rust-app /usr/local/bin/rust-app
COPY --from=builder /tmp/build-attestation.json /var/attestations/build.json
COPY --from=builder /tmp/witness-pub.pem /var/attestations/witness-pub.pem
ENTRYPOINT ["rust-app"]
