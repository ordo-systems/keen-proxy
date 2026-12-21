FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates cmake curl fakeroot gcc libc6-dev libjson-c-dev libssl-dev \
    make meson ninja-build openssl pkg-config zlib1g-dev zstd \
    && rm -rf /var/lib/apt/lists/*

COPY packaging/ci/setup-tools.sh /tmp/setup-tools.sh
RUN bash /tmp/setup-tools.sh /usr/local/bin && rm /tmp/setup-tools.sh

# Add the OpenWrt 24.10 opkg client for disposable native lifecycle checks.
RUN set -eu; \
    source_tree() { \
        mkdir "/tmp/$1"; \
        curl -fsSL "https://codeload.github.com/$2/tar.gz/$3" -o "/tmp/$1.tar.gz"; \
        tar -xzf "/tmp/$1.tar.gz" --strip-components=1 -C "/tmp/$1"; \
    }; \
    source_tree libubox openwrt/libubox 49056d178f42da98048a5d4c23f83a6f6bc6dd80; \
    source_tree opkg openwrt/opkg-lede 38eccbb1fd694d4798ac1baf88f9ba83d1eac616; \
    cmake -S /tmp/libubox -B /tmp/libubox/build -DBUILD_LUA=OFF -DBUILD_EXAMPLES=OFF; \
    cmake --build /tmp/libubox/build -j 2; \
    cmake --install /tmp/libubox/build; \
    cmake -S /tmp/opkg -B /tmp/opkg/build -DBUILD_TESTS=OFF -DSTATIC_UBOX=ON -DLOCK_FILE=/tmp/opkg.lock; \
    cmake --build /tmp/opkg/build -j 2; \
    install -m 755 /tmp/opkg/build/src/opkg-cl /usr/local/bin/opkg; \
    rm -rf /tmp/libubox* /tmp/opkg*
