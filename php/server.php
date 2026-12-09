<?php
declare(strict_types=1);

require_once __DIR__ . '/store.php';

const MAX_BODY_BYTES = 8192;
const MAX_IP_WINDOW = 20;
const MAX_ADMIN_IP_WINDOW = 30;
const MAX_ENROLL_IP_WINDOW = 5;
const PROVISION_MARKER = 'nyami-provision-v1';
const DEFAULT_ENROLL = '/v1/enroll';
const DEFAULT_ADMIN = '/h5nq7w2cb';

function env_value(string $name, ?string $fallback = null): ?string
{
    $value = getenv($name);
    if ($value === false || $value === '') {
        return $fallback;
    }
    return $value;
}

function fail(string $message): never
{
    if (defined('STDERR')) {
        fwrite(STDERR, "[webhook] " . $message . "\n");
    } else {
        error_log("[webhook] " . $message);
    }
    if (!headers_sent()) {
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        header_remove('X-Powered-By');
        http_response_code(500);
    }
    echo json_encode(['ok' => false, 'error' => 'server_misconfigured']);
    exit(1);
}

function guard_fatal(): void
{
    ini_set('display_errors', '0');
    ini_set('log_errors', '1');
    header_remove('X-Powered-By');
    $last = error_get_last();
    if (is_array($last) && in_array($last['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR], true)) {
        if (!headers_sent()) {
            header('Content-Type: application/json; charset=utf-8');
            header('Cache-Control: no-store');
            http_response_code(500);
            echo json_encode(['ok' => false, 'error' => 'server_misconfigured']);
        }
        error_log('[webhook] fatal: ' . $last['message'] . ' in ' . $last['file'] . ':' . $last['line']);
    }
}

function require_openssl(): void
{
    if (!extension_loaded('openssl') || !function_exists('openssl_encrypt')) {
        fail(
            'the openssl extension is required for AES-256-GCM but is not loaded; ' .
            'enable extension=openssl in php.ini, or start the built-in server with ' .
            '-d extension_dir=<php>/ext -d extension=openssl'
        );
    }
    $modes = openssl_get_cipher_methods();
    if (!in_array('aes-256-gcm', $modes, true)) {
        fail('this OpenSSL build lacks aes-256-gcm; upgrade OpenSSL');
    }
}

function master_key(string $value): string
{
    if ($value === '') {
        fail('NYAMI_MASTER_KEY is not set; run `php init.php` to create one');
    }
    $value = trim($value);
    if (preg_match('/^[0-9a-fA-F]{64}$/', $value) === 1) {
        return hex2bin($value);
    }
    $raw = base64_decode($value, true);
    if ($raw === false) {
        $raw = base64_decode(strtr($value, '-_', '+/'), true);
    }
    if ($raw === false || strlen($raw) !== 32) {
        fail('NYAMI_MASTER_KEY must decode to exactly 32 bytes as base64 or 64 hex characters');
    }
    return $raw;
}

function provision_proof(string $secret): string
{
    return hash('sha256', PROVISION_MARKER . "\n" . $secret);
}

function respond(int $status, array $body, array $extraHeaders = []): void
{
    $text = json_encode($body, JSON_UNESCAPED_SLASHES);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    header_remove('X-Powered-By');
    foreach ($extraHeaders as $name => $value) {
        header($name . ': ' . $value);
    }
    http_response_code($status);
    echo $text;
}

function client_ip(): string
{
    return $_SERVER['REMOTE_ADDR'] ?? 'unknown';
}

function read_json_body(): array
{
    $raw = file_get_contents('php://input', false, null, 0, MAX_BODY_BYTES + 1);
    if ($raw === false || $raw === '') {
        return ['error' => 'empty_body'];
    }
    if (strlen($raw) > MAX_BODY_BYTES) {
        return ['error' => 'body_too_large'];
    }
    $value = json_decode($raw, true);
    if (!is_array($value)) {
        return ['error' => 'invalid_json'];
    }
    return ['value' => $value];
}

function body_status(string $error): int
{
    return $error === 'body_too_large' ? 413 : 400;
}

function console_requested(): bool
{
    if (env_value('NYAMI_CONSOLE_OPEN') === '1') {
        return true;
    }
    $host = strtolower((string) ($_SERVER['HTTP_HOST'] ?? ''));
    if ($host === '') {
        return false;
    }
    $name = $host[0] === '[' ? substr($host, 0, strpos($host, ']') + 1) : explode(':', $host)[0];
    return in_array($name, ['localhost', '127.0.0.1', '[::1]'], true);
}

function main(): void
{
    register_shutdown_function('guard_fatal');
    require_openssl();
    $dataDir = env_value('NYAMI_DATA_DIR', __DIR__ . '/data');
    $key = master_key(env_value('NYAMI_MASTER_KEY', ''));
    $eventKey = derive_event_key($key);
    $enrollBase = enrollment_path('NYAMI_ENROLL_PATH', env_value('NYAMI_ENROLL_PATH', DEFAULT_ENROLL));
    $adminBase = preg_path('NYAMI_ADMIN_PATH', env_value('NYAMI_ADMIN_PATH', DEFAULT_ADMIN));
    if ($enrollBase === $adminBase) {
        fail('NYAMI_ENROLL_PATH and NYAMI_ADMIN_PATH must differ');
    }
    $adminToken = (string) env_value('NYAMI_ADMIN_TOKEN', '');
    if (strlen($adminToken) < 16) {
        fail('NYAMI_ADMIN_TOKEN must be at least 16 characters; set it to a random 32+ character value');
    }
    $provisionSecret = (string) env_value('NYAMI_PROVISION_SECRET', '');
    if ($provisionSecret === '' && env_value('NYAMI_ALLOW_OPEN_ENROLLMENT') !== '1') {
        fail('NYAMI_PROVISION_SECRET is not set; enrollment would be open to anyone. Set it to a '
            . 'random 32+ character value and build clients with the same value, or set '
            . 'NYAMI_ALLOW_OPEN_ENROLLMENT=1 deliberately');
    }
    if ($provisionSecret !== '' && strlen($provisionSecret) < 32) {
        fail('NYAMI_PROVISION_SECRET must be at least 32 characters');
    }
    if (!is_dir($dataDir) && !mkdir($dataDir, 0700, true) && !is_dir($dataDir)) {
        fail('cannot create data directory ' . $dataDir);
    }

    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
    $path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
    if (strlen($path) > 1 && str_ends_with($path, '/')) {
        $path = substr($path, 0, -1);
    }
    $segments = array_values(array_filter(explode('/', $path), static fn ($p) => $p !== ''));

    if ($path === $enrollBase) {
        if (!allow($dataDir, 'enroll', client_ip(), MAX_ENROLL_IP_WINDOW)) {
            respond(429, ['ok' => false, 'error' => 'rate_limited']);
            return;
        }
        if ($method !== 'POST') {
            respond(405, ['ok' => false, 'error' => 'method_not_allowed'], ['Allow' => 'POST']);
            return;
        }
        $body = read_json_body();
        if (isset($body['error']) && $body['error'] !== 'empty_body') {
            respond(body_status($body['error']), ['ok' => false, 'error' => $body['error']]);
            return;
        }
        if ($provisionSecret !== '') {
            $proof = is_array($body['value'] ?? null) ? ($body['value']['proof'] ?? null) : null;
            if (!is_string($proof) || !hash_equals(provision_proof($provisionSecret), $proof)) {
                respond(401, ['ok' => false, 'error' => 'unauthorized']);
                return;
            }
        }
        $label = is_array($body['value'] ?? null) && is_string($body['value']['label'] ?? null)
            ? $body['value']['label'] : '';
        $created = create_endpoint($dataDir, $key, $label);
        respond(201, [
            'ok' => true,
            'endpoint_id' => $created['id'],
            'path' => $enrollBase . '/' . $created['route'],
            'key' => $created['key'],
            'algorithm' => 'aes-256-gcm',
        ]);
        return;
    }

    if (str_starts_with($path, $enrollBase . '/')) {
        if (!allow($dataDir, 'ingest', client_ip(), MAX_IP_WINDOW)) {
            respond(429, ['ok' => false, 'error' => 'rate_limited']);
            return;
        }
        if ($method !== 'POST') {
            respond(405, ['ok' => false, 'error' => 'method_not_allowed'], ['Allow' => 'POST']);
            return;
        }
        $enrollOffset = count(array_filter(explode('/', $enrollBase), static fn ($p) => $p !== ''));
        $remainder = array_slice($segments, $enrollOffset);
        if (count($remainder) !== 1) {
            respond(404, ['ok' => false, 'error' => 'not_found']);
            return;
        }
        $state = load_store($dataDir);
        [$endpoint, $id] = find_endpoint($state, $remainder[0]);
        if ($endpoint === null) {
            respond(404, ['ok' => false, 'error' => 'not_found']);
            return;
        }
        $body = read_json_body();
        if (isset($body['error'])) {
            respond(body_status($body['error']), ['ok' => false, 'error' => $body['error']]);
            return;
        }
        $envelope = $body['value'];
        $encrypted = is_array($envelope) && ($envelope['alg'] ?? null) === 'AES-256-GCM';
        $allowPlaintext = (string) env_value('NYAMI_REQUIRE_ENCRYPTED', '') === '' ? true
            : !in_array(strtolower((string) env_value('NYAMI_REQUIRE_ENCRYPTED', '')), ['1', 'true', 'yes'], true);
        if (!$encrypted && !$allowPlaintext) {
            respond(400, ['ok' => false, 'error' => 'unencrypted_report_rejected']);
            return;
        }
        if (!$encrypted) {
            $result = record_event($dataDir, $eventKey, (int) $id, $envelope, false);
        } else {
            if (!is_string($envelope['nonce'] ?? null) || !is_string($envelope['ct'] ?? null)) {
                respond(400, ['ok' => false, 'error' => 'unencrypted_report_rejected']);
                return;
            }
            $routeKey = route_key($key, $endpoint);
            if ($routeKey === '') {
                fail('endpoint ' . $id . ' has an unusable key; revoke it and enroll the client again');
            }
            $raw = base64_decode($envelope['ct'], true);
            if ($raw === false || strlen($raw) < 17) {
                respond(400, ['ok' => false, 'error' => 'decryption_failed']);
                return;
            }
            try {
                $report = json_decode(decrypt_blob($routeKey, [
                    'n' => $envelope['nonce'],
                    't' => base64_encode(substr($raw, -16)),
                    'c' => base64_encode(substr($raw, 0, -16)),
                ]), true);
                if (!is_array($report)) {
                    throw new RuntimeException('decrypted report is not a JSON object');
                }
            } catch (RuntimeException $error) {
                respond(400, ['ok' => false, 'error' => 'decryption_failed']);
                return;
            }
            $result = record_event($dataDir, $eventKey, (int) $id, $report);
        }
        if ($result !== 'ok') {
            respond($result === 'replayed' ? 409 : 400, ['ok' => false, 'error' => $result]);
            return;
        }
        respond(202, ['ok' => true, 'endpoint_id' => (int) $id]);
        return;
    }

    if ($path === $adminBase) {
        if ($method !== 'GET') {
            respond(401, ['ok' => false, 'error' => 'unauthorized']);
            return;
        }
        if (!console_requested()) {
            respond(401, ['ok' => false, 'error' => 'console_local_only']);
            return;
        }
        $header = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
        if (!str_starts_with($header, 'Bearer ')
            || !score_safe_equal(substr($header, 7), $adminToken)) {
            respond(401, ['ok' => false, 'error' => 'unauthorized']);
            return;
        }
        header('Content-Type: text/html; charset=utf-8');
        header('Cache-Control: no-store');
        header('Content-Security-Policy: default-src \'none\'; style-src \'unsafe-inline\'; '
            . 'script-src \'unsafe-inline\'; connect-src \'self\'; img-src \'self\' data:; '
            . 'base-uri \'none\'; form-action \'none\'; frame-ancestors \'none\'');
        header('X-Frame-Options: DENY');
        header('Referrer-Policy: no-referrer');
        header_remove('X-Powered-By');
        $page = file_get_contents(dirname(__DIR__) . '/admin.html');
        if ($page === false) {
            fail('admin.html is missing from the webhook-server directory');
        }
        echo $page;
        return;
    }

    $adminOffset = count(array_filter(explode('/', $adminBase), static fn ($p) => $p !== ''));
    if (str_starts_with($path, $adminBase . '/')) {
        if (!allow($dataDir, 'admin', client_ip(), MAX_ADMIN_IP_WINDOW)) {
            respond(429, ['ok' => false, 'error' => 'rate_limited']);
            return;
        }
        $header = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
        if (!str_starts_with($header, 'Bearer ')
            || !score_safe_equal(substr($header, 7), $adminToken)) {
            respond(401, ['ok' => false, 'error' => 'unauthorized']);
            return;
        }
        $route = '/' . implode('/', array_slice($segments, $adminOffset));
        if ($route === '/endpoints' && $method === 'GET') {
            respond(200, ['ok' => true, 'endpoints' => public_endpoints($dataDir, $key, $enrollBase)]);
            return;
        }
        if ($route === '/endpoints' && $method === 'POST') {
            $body = read_json_body();
            if (isset($body['error']) && $body['error'] !== 'empty_body') {
                respond(body_status($body['error']), ['ok' => false, 'error' => $body['error']]);
                return;
            }
            $label = is_array($body['value'] ?? null) && is_string($body['value']['label'] ?? null)
                ? $body['value']['label'] : '';
            $created = create_endpoint($dataDir, $key, $label);
            respond(201, [
                'ok' => true,
                'endpoint' => ['id' => $created['id'], 'label' => $created['label']],
                'path' => $enrollBase . '/' . $created['route'],
                'key' => $created['key'],
                'algorithm' => 'aes-256-gcm',
            ]);
            return;
        }
        if (preg_match('#^/endpoints/(\d{1,10})/revoke$#', $route, $match) === 1 && $method === 'POST') {
            $ok = revoke_endpoint($dataDir, (int) $match[1]);
            respond($ok ? 200 : 404, ['ok' => $ok]);
            return;
        }
        if ($route === '/events' && $method === 'GET') {
            $limit = isset($_GET['limit']) ? (int) $_GET['limit'] : 100;
            respond(200, ['ok' => true, 'events' => list_events($dataDir, $eventKey, $limit)]);
            return;
        }
        respond(404, ['ok' => false, 'error' => 'not_found']);
        return;
    }

    respond(404, ['ok' => false, 'error' => 'not_found']);
}

main();
