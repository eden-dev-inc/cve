FROM docker.io/library/perl:5.42.3-slim-trixie@sha256:edd5c4253256b00e81992d3209e79da4d24db3d10011e556885799082a82002a
ADD --checksum=sha256:324fb82576c7f40b00bd007d008468efebb949eb7c746020be2d64b197060428 https://deb.debian.org/debian/pool/main/libi/libimage-exiftool-perl/libimage-exiftool-perl_13.25+dfsg-1_all.deb /tmp/product.deb

RUN --network=none dpkg-deb --extract /tmp/product.deb /opt/product && rm /tmp/product.deb
USER 65534:65534
CMD ["perl", "-I/opt/product/usr/share/perl5", "/opt/product/usr/bin/exiftool", "-ver"]
