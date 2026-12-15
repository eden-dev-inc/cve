FROM docker.io/library/debian:trixie-20261123-slim@sha256:ab3b3c8c5159eebfca4376430132d53c4d425f869c765ecbe47177a030da575d
ADD --checksum=sha256:f36cbfb856f7f6a33bc1b7459d01b015d1cdc1905208c308f1f48223d84245c1 https://gitlab.com/api/v4/projects/86730559/packages/generic/hmailserver/6.3.8/hmailserver_6.3.8-1~debian13_amd64.deb /tmp/product.deb

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libldap2 libpq5 libssl3t64 libstdc++6 zlib1g \
    && dpkg-deb --extract /tmp/product.deb /opt/product \
    && test -x /opt/product/usr/bin/hmailserver \
    && dpkg-deb --field /tmp/product.deb Version > /opt/product/VERSION \
    && rm /tmp/product.deb && rm -rf /var/lib/apt/lists/*
USER 65534:65534
CMD ["cat", "/opt/product/VERSION"]
