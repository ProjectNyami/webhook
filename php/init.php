<?php
declare(strict_types=1);

$directory = $argv[1] ?? './data';
if (!is_dir($directory) && !mkdir($directory, 0700, true) && !is_dir($directory)) {
    fwrite(STDERR, "cannot create " . $directory . "\n");
    exit(1);
}
$target = rtrim($directory, '/\\') . DIRECTORY_SEPARATOR . 'secrets.env';
if (is_file($target)) {
    fwrite(STDERR, $target . " already exists; refusing to overwrite\n");
    exit(1);
}
$lines = [
    'NYAMI_MASTER_KEY=' . base64_encode(random_bytes(32)),
    'NYAMI_ADMIN_TOKEN=' . rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '='),
    'NYAMI_PROVISION_SECRET=' . rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '='),
    'NYAMI_ENROLL_PATH=/v1/enroll',
    'NYAMI_ADMIN_PATH=/h5nq7w2cb',
];
if (file_put_contents($target, implode("\n", $lines) . "\n", LOCK_EX) === false) {
    fwrite(STDERR, "cannot write " . $target . "\n");
    exit(1);
}
@chmod($target, 0600);
fwrite(STDOUT, "wrote " . $target . "\n");
fwrite(STDOUT, "Serve with: php -S 127.0.0.1:8787 server.php, exporting the four values from\n");
fwrite(STDOUT, "that file into the web server process. The master key decrypts stored routes and\n");
fwrite(STDOUT, "events: back it up. The provisioning secret is compiled into clients.\n");
