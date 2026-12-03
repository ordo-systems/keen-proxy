ARG DEBIAN_BASE=debian:bookworm-slim
FROM adguard/adguardhome:v0.107.76@sha256:7157eb1dc3b26c7af1d6898759a7b3f7d0fa09891fbd2d3caa6abc1057a9179b AS adguard

FROM ${DEBIAN_BASE}
RUN apt-get -o Acquire::Retries=5 --error-on=any update && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
    ca-certificates curl dnsmasq-base dnsutils iproute2 iptables openssl python3 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=adguard /opt/adguardhome/AdGuardHome /usr/local/bin/AdGuardHome
COPY adguard.sh /work/adguard.sh
