FROM rust:1.95-slim-bookworm
ARG VERSION
ARG TARGETARCH
RUN rustup target add wasm32v1-none
COPY SHA256SUMS bombyxd-${VERSION}-*-unknown-linux-gnu.tar.gz reel-${VERSION}-*-unknown-linux-gnu.tar.gz /tmp/release/
RUN set -eu; \
    case "$TARGETARCH" in amd64) t=x86_64-unknown-linux-gnu ;; arm64) t=aarch64-unknown-linux-gnu ;; *) exit 1 ;; esac; \
    cd /tmp/release; \
    for n in bombyxd reel; do \
        f="$n-$VERSION-$t.tar.gz"; \
        grep " $f\$" SHA256SUMS | sha256sum -c -; \
        tar -xzf "$f" -C /usr/local/bin "$n"; \
    done; \
    mkdir -p /usr/share/doc/bombyx; \
    tar -xzf "reel-$VERSION-$t.tar.gz" -C /usr/share/doc/bombyx LICENSE NOTICE THIRD_PARTY_LICENSES; \
    rm -rf /tmp/release
ENV XDG_CACHE_HOME=/cache
RUN set -eu; \
    mkdir -m 1777 /cache /work; \
    reel init /tmp/warm/app; \
    cd /tmp/warm/app && cargo fetch; \
    reel node & node=$!; \
    until [ -e /cache/bombyx/reel/rpc-18545.cookie ]; do kill -0 "$node"; sleep 1; done; \
    kill -INT "$node"; wait "$node"; \
    rm -rf /tmp/warm; \
    chmod -R a+rwX "$CARGO_HOME" /cache/bombyx
LABEL org.opencontainers.image.source=https://github.com/BombyxNetwork/bombyx \
      org.opencontainers.image.description="Bombyx local devnet and contract toolchain: reel, bombyxd, Rust with wasm32v1-none" \
      org.opencontainers.image.licenses=Apache-2.0 \
      org.opencontainers.image.version=${VERSION}
WORKDIR /work
EXPOSE 18545
STOPSIGNAL SIGINT
CMD ["reel", "node", "--host", "0.0.0.0"]
