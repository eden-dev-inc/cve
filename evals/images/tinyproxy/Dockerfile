FROM docker.io/library/debian:trixie-20261123-slim@sha256:ab3b3c8c5159eebfca4376430132d53c4d425f869c765ecbe47177a030da575d
ADD --checksum=sha256:d0f4177d8ec7c128fd3246d7ec3eb5a72eac72b5d2c0d81f5d9abd26c33673ef https://deb.debian.org/debian/pool/main/t/tinyproxy/tinyproxy-bin_1.11.2-1_amd64.deb /tmp/product.deb

RUN --network=none dpkg-deb --extract /tmp/product.deb /opt/product && rm /tmp/product.deb
USER 65534:65534
CMD ["/opt/product/usr/bin/tinyproxy", "-v"]
