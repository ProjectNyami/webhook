{$NYAMI_DOMAIN:localhost} {
	encode zstd gzip

	request_body {
		max_size 16KB
	}

	log {
		output discard
	}

	header {
		-Server
		X-Content-Type-Options nosniff
		Referrer-Policy no-referrer
	}

	root * /srv/php

	php_fastcgi php:9000 {
		try_files /server.php
	}
}
