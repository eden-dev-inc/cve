FROM docker.io/library/wordpress:7.2.0-php8.3-apache@sha256:b7e75a20416ceefe24762ce6b007fb5fe22aaf10c4de72e5435a7f1a926c021f
ADD --checksum=sha256:942cbd5ffcd521d4af58643d114c80f8d83aeef89cd944126dfee5b14c5bdefb https://downloads.wordpress.org/plugin/invoicing.2.8.70.zip /tmp/getpaid.zip

RUN --network=none php -r 'foreach (array_slice($argv, 1) as $path) { $zip = new ZipArchive(); if ($zip->open($path) !== true || !$zip->extractTo("/usr/src/wordpress/wp-content/plugins")) exit(1); $zip->close(); unlink($path); }' /tmp/getpaid.zip \
    && test -f /usr/src/wordpress/wp-content/plugins/invoicing/invoicing.php
CMD ["php", "-l", "/usr/src/wordpress/wp-content/plugins/invoicing/invoicing.php"]
