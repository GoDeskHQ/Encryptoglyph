<?php
// Client for the Encryptoglyph /v2 service (EG-10), for Hostrack (FOSSBilling) and other PHP apps.
//
//   $eg = new ServiceClient(getenv('EG_URL'), tokenFile: '/run/secrets/eg-token');
//   $dk = $eg->datakey('hostrack/secrets', ['table' => 'settings']);
//   // encrypt locally with $dk['dek'] (Keyring), store $dk['wrapped_dek'] next to the data
//
// Unwrapped DEKs are cached per process for $dekCacheTtl seconds, so a short outage does not
// stop reads of recently used rows.
declare(strict_types=1);

namespace GoDesk\Encryptoglyph;

final class ServiceError extends \RuntimeException
{
    public function __construct(public readonly int $status, public readonly string $error)
    {
        parent::__construct("$status: $error");
    }
}

final class ServiceClient
{
    private string $token;
    private string $base;
    /** @var array<string,array{0:string,1:float,2:int}> */
    private array $cache = [];

    public function __construct(
        string $baseUrl,
        string $token = '',
        string $tokenFile = '',
        private float $timeout = 5.0,
        private float $dekCacheTtl = 300.0,
        private int $dekCacheMaxUses = 100000,
    ) {
        if ($tokenFile !== '') {
            $token = trim((string) file_get_contents($tokenFile));
        }
        if (!str_starts_with($token, 'egs_')) {
            throw new \InvalidArgumentException('service token must start with egs_');
        }
        if ($baseUrl === '') {
            throw new \InvalidArgumentException('baseUrl required');
        }
        $this->token = $token;
        $this->base = rtrim($baseUrl, '/');
    }

    /** @param array<string,mixed> $c */
    private static function ctx(array $c): array
    {
        return [
            'table' => $c['table'] ?? 'default',
            'record_id' => (string) ($c['record_id'] ?? '-'),
            'field' => $c['field'] ?? '',
            'schema_version' => (int) ($c['schema_version'] ?? 1),
        ];
    }

    /** @return array<string,mixed> */
    private function call(string $method, string $path, ?array $body = null): array
    {
        $headers = "Authorization: Bearer {$this->token}\r\nContent-Type: application/json\r\n";
        $opts = ['http' => ['method' => $method, 'header' => $headers, 'timeout' => $this->timeout,
                            'ignore_errors' => true]];
        if ($body !== null) {
            $opts['http']['content'] = json_encode($body, JSON_THROW_ON_ERROR);
        }
        $raw = @file_get_contents($this->base . $path, false, stream_context_create($opts));
        if ($raw === false || !isset($http_response_header[0])) {
            throw new ServiceError(0, 'encryptoglyph unreachable');
        }
        preg_match('#\s(\d{3})\s#', $http_response_header[0] . ' ', $m);
        $status = (int) ($m[1] ?? 0);
        $data = json_decode($raw, true);
        $data = is_array($data) ? $data : [];
        if ($status < 200 || $status >= 300) {
            throw new ServiceError($status, (string) ($data['error'] ?? 'error'));
        }
        return $data;
    }

    public function whoami(): array { return $this->call('GET', '/v2/whoami'); }
    public function getKey(string $keyId): array { return $this->call('GET', "/v2/keys/$keyId"); }
    public function rotate(string $keyId): array { return $this->call('POST', "/v2/keys/$keyId/rotate"); }

    public function ensureKey(string $keyId, string $tenant, string $purpose, ?int $rotationDays = null): array
    {
        try {
            return $this->getKey($keyId);
        } catch (ServiceError $e) {
            if ($e->status !== 404) {
                throw $e;
            }
        }
        try {
            return $this->call('POST', '/v2/keys', ['key_id' => $keyId, 'tenant' => $tenant,
                                                    'purpose' => $purpose, 'rotation_days' => $rotationDays]);
        } catch (ServiceError $e) {
            if ($e->status === 409) {
                return $this->getKey($keyId);
            }
            throw $e;
        }
    }

    /** @return array{key_id:string,kid:string,dek:string,wrapped_dek:string} */
    public function datakey(string $keyId, array $context = []): array
    {
        $r = $this->call('POST', '/v2/datakey', ['key_id' => $keyId, 'context' => self::ctx($context)]);
        $dek = base64_decode($r['dek_b64'], true);
        $this->remember("$keyId|{$r['wrapped_dek']}", $dek);
        return ['key_id' => $r['key_id'], 'kid' => $r['kid'], 'dek' => $dek, 'wrapped_dek' => $r['wrapped_dek']];
    }

    public function decryptDatakey(string $keyId, string $wrappedDek, array $context = []): string
    {
        $k = "$keyId|$wrappedDek";
        if (isset($this->cache[$k]) && $this->cache[$k][1] > microtime(true)
            && ($this->dekCacheMaxUses <= 0 || $this->cache[$k][2] < $this->dekCacheMaxUses)) {
            $this->cache[$k][2]++;
            return $this->cache[$k][0];
        }
        unset($this->cache[$k]);
        $r = $this->call('POST', '/v2/datakey/decrypt',
            ['key_id' => $keyId, 'wrapped_dek' => $wrappedDek, 'context' => self::ctx($context)]);
        $dek = base64_decode($r['dek_b64'], true);
        $this->remember($k, $dek);
        return $dek;
    }

    public function wrap(string $keyId, string $plaintext, array $context = []): string
    {
        return $this->call('POST', '/v2/wrap', ['key_id' => $keyId, 'plaintext_b64' => base64_encode($plaintext),
                                                'context' => self::ctx($context)])['ciphertext_b64'];
    }

    /** @return array{plaintext:string,needs_rewrap:bool} */
    public function unwrap(string $keyId, string $ciphertextB64, array $context = []): array
    {
        $r = $this->call('POST', '/v2/unwrap', ['key_id' => $keyId, 'ciphertext_b64' => $ciphertextB64,
                                                'context' => self::ctx($context)]);
        return ['plaintext' => base64_decode($r['plaintext_b64'], true), 'needs_rewrap' => (bool) $r['needs_rewrap']];
    }

    public function rewrap(string $keyId, string $ciphertextB64, array $context = []): array
    {
        return $this->call('POST', '/v2/rewrap', ['key_id' => $keyId, 'ciphertext_b64' => $ciphertextB64,
                                                  'context' => self::ctx($context)]);
    }

    private function remember(string $k, string $dek): void
    {
        if ($this->dekCacheTtl > 0) {
            $this->cache[$k] = [$dek, microtime(true) + $this->dekCacheTtl, 0];
        }
    }
}
