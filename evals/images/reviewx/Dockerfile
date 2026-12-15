FROM docker.io/library/wordpress:7.2.0-php8.3-apache@sha256:b7e75a20416ceefe24762ce6b007fb5fe22aaf10c4de72e5435a7f1a926c021f
ADD --checksum=sha256:fc14c4f29b37ce23074bddd243784dcffdd4f991cfe87c24c2a5ff3278881455 https://downloads.wordpress.org/plugin/woocommerce.11.3.2.zip /tmp/woocommerce.zip
ADD --checksum=sha256:2f88722115ae6ec23b56191bac4f3a2bbb7f9e50e0acb68d2fd9073eda4d0f37 https://downloads.wordpress.org/plugin/reviewx.3.2.0.zip /tmp/reviewx.zip

RUN --network=none php -r 'foreach (array_slice($argv, 1) as $path) { $zip = new ZipArchive(); if ($zip->open($path) !== true || !$zip->extractTo("/usr/src/wordpress/wp-content/plugins")) exit(1); $zip->close(); unlink($path); }' /tmp/woocommerce.zip /tmp/reviewx.zip \
    && test -f /usr/src/wordpress/wp-content/plugins/woocommerce/woocommerce.php \
    && test -f /usr/src/wordpress/wp-content/plugins/reviewx/reviewx.php
CMD ["php", "-l", "/usr/src/wordpress/wp-content/plugins/reviewx/reviewx.php"]
