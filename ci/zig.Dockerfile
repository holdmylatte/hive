# Hive's CI image: Debian with Zig 0.17.0, for `hive-runner setup --build`
# (HV-189). Build it for one platform:
#
#   hive-runner setup --build linux-arm64=<path to this file> --yes
#
# TARGETARCH is set by the builder (arm64 or amd64). Each Zig tarball is
# checked by its SHA-256 from https://ziglang.org/download/index.json.
# ca-certificates: `deps: zig` fetches packages over https in a VM made from
# this image.
FROM docker.io/library/debian:stable
ARG TARGETARCH
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl xz-utils \
 && rm -rf /var/lib/apt/lists/*
RUN set -e; \
    case "$TARGETARCH" in \
      arm64) z=zig-aarch64-linux-0.17.0; sum=9e8d11661d4ae3bd57702a3832781e23ad151dde5798e16a5ccd503f65234ff8 ;; \
      amd64) z=zig-x86_64-linux-0.17.0; sum=1cbe9df9f27e6b78d14ccbca43b6703a404ef79ef1c463de901d7f088d4e2026 ;; \
      *) echo "no Zig for $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/zig.tar.xz "https://ziglang.org/download/0.17.0/$z.tar.xz"; \
    echo "$sum  /tmp/zig.tar.xz" | sha256sum -c -; \
    tar -xJf /tmp/zig.tar.xz -C /opt; \
    rm /tmp/zig.tar.xz; \
    ln -s "/opt/$z/zig" /usr/local/bin/zig; \
    zig version
