FROM php:8.4-fpm-alpine

RUN php -r "if (!extension_loaded('openssl')) { fwrite(STDERR, 'openssl missing from this PHP build; AES-256-GCM secrets cannot be stored'.PHP_EOL); exit(1); }" \
    && php -r "if (!in_array('aes-256-gcm', openssl_get_cipher_methods(), true)) { fwrite(STDERR, 'this OpenSSL build lacks aes-256-gcm'.PHP_EOL); exit(1); }"

COPY docker/zz-nyami.conf /usr/local/etc/php-fpm.d/zz-nyami.conf
COPY docker/php-entrypoint.sh /usr/local/bin/php-entrypoint
RUN chmod 0755 /usr/local/bin/php-entrypoint

WORKDIR /srv

COPY php/server.php php/store.php /srv/php/
COPY admin.html /srv/admin.html

ENTRYPOINT ["/usr/local/bin/php-entrypoint"]
CMD ["php-fpm"]
