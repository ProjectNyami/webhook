<?php
declare(strict_types=1);

const MAX_EVENTS = 500;
const MAX_EVENTS_PER_ENDPOINT = 50;
const MAX_ENDPOINTS = 10000;
const MAX_NONCES = 64;
const MAX_CLOCK_SKEW_SECONDS = 300;
const IP_WINDOW_SECONDS = 60;
const REASONS = ['unhandled_exception', 'guard_termination', 'unknown'];
const EVENT_KEY_INFO = 'nyami-event-v1';
const STORE_VERSION = 2;

function secret_hash(string $secret): string
{
    return hash('sha256', $secret);
}

function score_safe_equal(string $a, string $b): bool
{
    return hash_equals(secret_hash($a), secret_hash($b));
}

function encrypt_blob(string $key, string $plaintext): array
{
    $nonce = random_bytes(12);
    $tag = '';
    $cipher = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, '', 16);
    if ($cipher === false) {
        fail('AES-256-GCM encryption failed; confirm the openssl extension is enabled');
    }
    return [
        'n' => base64_encode($nonce),
        't' => base64_encode($tag),
        'c' => base64_encode($cipher),
    ];
}

function decrypt_blob(string $key, array $record): string
{
    if (!isset($record['n'], $record['t'], $record['c'])) {
        throw new RuntimeException('encrypted record is malformed; restore it from a backup');
    }
    $nonce = base64_decode((string) $record['n'], true);
    $tag = base64_decode((string) $record['t'], true);
    if ($nonce === false || strlen($nonce) !== 12 || $tag === false || strlen($tag) !== 16) {
        throw new RuntimeException('encrypted record has an invalid nonce or tag length');
    }
    $plain = openssl_decrypt(
        base64_decode((string) $record['c'], true),
        'aes-256-gcm',
        $key,
        OPENSSL_RAW_DATA,
        $nonce,
        $tag
    );
    if ($plain === false) {
        throw new RuntimeException('decryption failed with the configured key');
    }
    return $plain;
}

function derive_event_key(string $masterKey): string
{
    return hash_hkdf('sha256', $masterKey, 32, EVENT_KEY_INFO);
}

function store_path(string $dataDir): string
{
    return rtrim($dataDir, '/\\') . DIRECTORY_SEPARATOR . 'store.json';
}

function load_store(string $dataDir): array
{
    $file = store_path($dataDir);
    if (!is_file($file)) {
        return ['version' => STORE_VERSION, 'next_id' => 1, 'next_seq' => 0, 'endpoints' => [], 'events' => []];
    }
    $raw = file_get_contents($file);
    if ($raw === false) {
        fail('cannot read store file ' . $file);
    }
    $state = json_decode($raw, true);
    if (is_array($state) && ($state['version'] ?? null) === 1) {
        fail('store file ' . $file . ' uses the pre-release layout; delete it and re-enroll clients');
    }
    if (!is_array($state) || ($state['version'] ?? null) !== STORE_VERSION
        || !is_array($state['endpoints'] ?? null) || !is_array($state['events'] ?? null)) {
        fail('store file ' . $file . ' has an unsupported layout; expected version ' . STORE_VERSION);
    }
    if (!is_int($state['next_id'] ?? null) || $state['next_id'] < 1) {
        $state['next_id'] = 1;
        foreach (array_keys($state['endpoints']) as $id) {
            $state['next_id'] = max($state['next_id'], ((int) $id) + 1);
        }
    }
    if (!is_int($state['next_seq'] ?? null) || $state['next_seq'] < 0) {
        $state['next_seq'] = 0;
        foreach ($state['events'] as $event) {
            if (is_int($event['seq'] ?? null)) {
                $state['next_seq'] = max($state['next_seq'], $event['seq'] + 1);
            }
        }
    }
    return $state;
}

function save_store(string $dataDir, array $state): void
{
    $file = store_path($dataDir);
    $tmp = $file . '.tmp';
    $payload = json_encode($state, JSON_UNESCAPED_SLASHES);
    if ($payload === false) {
        fail('cannot serialize the store; existing data was not modified');
    }
    $handle = fopen($tmp, 'wb');
    if ($handle === false) {
        fail('cannot open ' . $tmp . ' for writing; check directory permissions');
    }
    try {
        if (fwrite($handle, $payload) !== strlen($payload)) {
            fail('short write to ' . $tmp . '; existing data was not modified');
        }
        fflush($handle);
        if (function_exists('fsync')) {
            @fsync($handle);
        }
    } finally {
        fclose($handle);
    }
    if (!rename($tmp, $file)) {
        fail('cannot replace ' . $file . '; check directory permissions');
    }
}

function nonce_value($value): ?string
{
    if (!is_string($value) || strlen($value) < 16 || strlen($value) > 64) {
        return null;
    }
    if (preg_match('#^[A-Za-z0-9+/]+={0,2}$#', $value) !== 1) {
        return null;
    }
    $decoded = base64_decode($value, true);
    return $decoded !== false && strlen($decoded) === 16 ? $value : null;
}

function normalize_event(array $raw, bool $requireNonce = true): ?array
{
    $nonce = $raw['nonce'] ?? null;
    if ($nonce === null && !$requireNonce) {
        $nonce = base64_encode(random_bytes(16));
    }
    $nonce = nonce_value($nonce);
    $code = $raw['exit_code'] ?? null;
    if ($nonce === null || !is_int($code) || $code < 0 || $code > 4294967295) {
        return null;
    }
    $at = time();
    if (array_key_exists('at', $raw)) {
        if (!is_string($raw['at'])) {
            return null;
        }
        $stamp = strtotime($raw['at']);
        if ($stamp === false || abs(time() - $stamp) > MAX_CLOCK_SKEW_SECONDS) {
            return null;
        }
        $at = $stamp;
    }
    return [
        'nonce' => $nonce,
        'exit_code' => $code,
        'reason' => in_array($raw['reason'] ?? null, REASONS, true) ? $raw['reason'] : 'unknown',
        'host' => substr((string) ($raw['host'] ?? ''), 0, 128),
        'platform' => substr((string) ($raw['platform'] ?? ''), 0, 32),
        'build_id' => substr((string) ($raw['build_id'] ?? ''), 0, 64),
        'explicit' => ($raw['explicit'] ?? false) === true,
        'at_iso' => gmdate('Y-m-d\TH:i:s\Z', $at),
    ];
}

function find_endpoint(array $state, string $route): array
{
    if (strlen($route) < 16 || strlen($route) > 128) {
        return [null, null];
    }
    $hash = secret_hash($route);
    foreach ($state['endpoints'] as $id => $endpoint) {
        if (score_safe_equal((string) $endpoint['path_hash'], $hash)) {
            if ($endpoint['revoked_at'] !== null) {
                return [null, null];
            }
            return [$state['endpoints'][$id], $id];
        }
    }
    return [null, null];
}

function preg_path(string $label, string $value): string
{
    if (preg_match('#^/[A-Za-z0-9_-]{8,128}$#', $value) !== 1) {
        fail($label . ' ' . json_encode($value) . ' must be "/" followed by 8-128 characters of [A-Za-z0-9_-]');
    }
    return $value;
}

function enrollment_path(string $label, string $value): string
{
    if (preg_match('#^(/[A-Za-z0-9_-]{1,128})+$#', $value) !== 1) {
        fail($label . ' ' . json_encode($value) . ' must be one or more segments, each "/" plus 1-128 characters of [A-Za-z0-9_-]');
    }
    return $value;
}

function allow(string $dataDir, string $scope, string $key, int $max): bool
{
    $file = rtrim($dataDir, '/\\') . DIRECTORY_SEPARATOR . 'ratelimit-' . $scope . '.json';
    $now = time();
    $handle = fopen($file, 'c+b');
    if ($handle === false) {
        fail('cannot open ' . $file . ' for the rate limiter; check permissions on ' . $dataDir);
    }
    try {
        if (!flock($handle, LOCK_EX)) {
            fail('cannot lock ' . $file . ' for the rate limiter; check the filesystem supports flock');
        }
        $raw = stream_get_contents($handle);
        $decoded = $raw === false || $raw === '' ? null : json_decode($raw, true);
        $buckets = is_array($decoded) ? $decoded : [];
        foreach ($buckets as $bucketKey => $bucket) {
            if (!is_array($bucket) || !is_int($bucket['start'] ?? null)
                || $now - $bucket['start'] >= IP_WINDOW_SECONDS) {
                unset($buckets[$bucketKey]);
            }
        }
        $bucket = $buckets[$key] ?? null;
        if ($bucket === null) {
            $buckets[$key] = ['start' => $now, 'count' => 1];
            $allowed = true;
        } else {
            $bucket['count'] += 1;
            $buckets[$key] = $bucket;
            $allowed = $bucket['count'] <= $max;
        }
        $payload = json_encode($buckets);
        if ($payload === false || ftruncate($handle, 0) === false
            || rewind($handle) === false || fwrite($handle, $payload) !== strlen($payload)
            || fflush($handle) === false) {
            fail('cannot persist rate limiter state to ' . $file . '; check free space and permissions');
        }
        return $allowed;
    } finally {
        flock($handle, LOCK_UN);
        fclose($handle);
    }
}

function create_endpoint(string $dataDir, string $key, string $label): array
{
    $state = load_store($dataDir);
    if (count($state['endpoints']) >= MAX_ENDPOINTS) {
        fail('endpoint capacity of ' . MAX_ENDPOINTS . ' reached; revoke endpoints before adding more');
    }
    $id = $state['next_id'];
    $state['next_id'] = $id + 1;
    $route = rtrim(strtr(base64_encode(random_bytes(24)), '+/', '-_'), '=');
    $routeKey = random_bytes(32);
    $safeLabel = substr($label, 0, 64);
    $routeHash = secret_hash($route);
    $state['endpoints'][(string) $id] = [
        'id' => $id,
        'label' => $safeLabel,
        'path_hash' => $routeHash,
        'route_hint' => substr($routeHash, 0, 12),
        'route_enc' => encrypt_blob($key, $route),
        'key_enc' => encrypt_blob($key, base64_encode($routeKey)),
        'created_at' => gmdate('Y-m-d\TH:i:s\Z'),
        'revoked_at' => null,
        'hits' => 0,
        'last_event_at' => null,
        'nonces' => [],
    ];
    save_store($dataDir, $state);
    return ['id' => $id, 'route' => $route, 'key' => base64_encode($routeKey), 'label' => $safeLabel];
}

function public_endpoints(string $dataDir, string $key, string $routePrefix = ''): array
{
    $state = load_store($dataDir);
    ksort($state['endpoints'], SORT_NUMERIC);
    $out = [];
    foreach ($state['endpoints'] as $endpoint) {
        $route = null;
        if ($endpoint['revoked_at'] === null && isset($endpoint['route_enc'])) {
            try {
                $route = $routePrefix . '/' . decrypt_blob($key, $endpoint['route_enc']);
            } catch (RuntimeException $error) {
                fail('endpoint ' . $endpoint['id'] . ' route cannot be decrypted with the configured master key; '
                    . 'restore NYAMI_MASTER_KEY or revoke the endpoint');
            }
        }
        $out[] = [
            'id' => $endpoint['id'],
            'label' => $endpoint['label'],
            'created_at' => $endpoint['created_at'],
            'revoked_at' => $endpoint['revoked_at'],
            'hits' => $endpoint['hits'],
            'last_event_at' => $endpoint['last_event_at'],
            'route_hint' => (string) ($endpoint['route_hint'] ?? ''),
            'route' => $route,
        ];
    }
    return $out;
}

function revoke_endpoint(string $dataDir, int $id): bool
{
    $state = load_store($dataDir);
    if (!isset($state['endpoints'][(string) $id])) {
        return false;
    }
    if ($state['endpoints'][(string) $id]['revoked_at'] === null) {
        $state['endpoints'][(string) $id]['revoked_at'] = gmdate('Y-m-d\TH:i:s\Z');
        save_store($dataDir, $state);
    }
    return true;
}

function route_key(string $masterKey, array $endpoint): string
{
    try {
        return base64_decode(decrypt_blob($masterKey, $endpoint['key_enc']), true) ?: '' ;
    } catch (RuntimeException $error) {
        fail('endpoint ' . $endpoint['id'] . ' cannot be decrypted with the configured master key; '
            . 'restore NYAMI_MASTER_KEY from the original setup or revoke the endpoint');
    }
}

function record_event(string $dataDir, string $eventKey, int $id, array $raw, bool $requireNonce = true): string
{
    $event = normalize_event($raw, $requireNonce);
    if ($event === null) {
        return 'invalid_event';
    }
    $state = load_store($dataDir);
    if (!isset($state['endpoints'][(string) $id]) || $state['endpoints'][(string) $id]['revoked_at'] !== null) {
        return 'not_found';
    }
    $nonces = is_array($state['endpoints'][(string) $id]['nonces'] ?? null)
        ? $state['endpoints'][(string) $id]['nonces'] : [];
    if (in_array($event['nonce'], $nonces, true)) {
        return 'replayed';
    }
    $at = gmdate('Y-m-d\TH:i:s\Z');
    $payload = [
        'exit_code' => $event['exit_code'],
        'reason' => $event['reason'],
        'host' => $event['host'],
        'platform' => $event['platform'],
        'build_id' => $event['build_id'],
        'explicit' => $event['explicit'],
        'at' => $event['at_iso'],
    ];
    $state['events'][] = [
        'endpoint_id' => $id,
        'seq' => $state['next_seq'],
        'at' => $at,
        'payload_enc' => encrypt_blob($eventKey, json_encode($payload, JSON_UNESCAPED_SLASHES) ?: '{}'),
    ];
    $state['next_seq'] += 1;
    $state['endpoints'][(string) $id]['hits'] += 1;
    $state['endpoints'][(string) $id]['last_event_at'] = $at;
    $nonces[] = $event['nonce'];
    $state['endpoints'][(string) $id]['nonces'] = array_slice($nonces, -MAX_NONCES);
    if (count($state['events']) > MAX_EVENTS) {
        $state['events'] = array_slice($state['events'], count($state['events']) - MAX_EVENTS);
    }
    $own = array_values(array_filter($state['events'], static fn ($e) => $e['endpoint_id'] === $id));
    if (count($own) > MAX_EVENTS_PER_ENDPOINT) {
        $drop = [];
        foreach (array_slice($own, 0, count($own) - MAX_EVENTS_PER_ENDPOINT) as $excess) {
            $drop[$excess['seq']] = true;
        }
        $state['events'] = array_values(array_filter(
            $state['events'],
            static fn ($e) => $e['endpoint_id'] !== $id || !isset($drop[$e['seq']])
        ));
    }
    save_store($dataDir, $state);
    return 'ok';
}

function list_events(string $dataDir, string $eventKey, int $limit): array
{
    $state = load_store($dataDir);
    $events = array_slice(array_reverse($state['events']), 0, max(1, min(MAX_EVENTS, $limit)));
    $out = [];
    foreach ($events as $entry) {
        try {
            $payload = json_decode(decrypt_blob($eventKey, $entry['payload_enc']), true);
            if (!is_array($payload)) {
                throw new RuntimeException('event payload is not an object');
            }
            $out[] = ['endpoint_id' => $entry['endpoint_id'], 'seq' => $entry['seq'], 'at' => $entry['at']] + $payload;
        } catch (RuntimeException $error) {
            $out[] = ['endpoint_id' => $entry['endpoint_id'], 'seq' => $entry['seq'], 'at' => $entry['at'], 'corrupt' => true];
        }
    }
    return $out;
}
