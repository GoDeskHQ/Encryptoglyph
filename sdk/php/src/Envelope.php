<?php
// Encryptoglyph envelope for PHP (EG-10). libsodium + OpenSSL, no other dependencies.
// Normative spec: docs/SPEC-ENVELOPE.md. Checked against testvectors/envelope.json.
declare(strict_types=1);

namespace GoDesk\Encryptoglyph;

final class DecryptError extends \RuntimeException
{
    public function __construct(string $message = 'decryption failed')
    {
        parent::__construct($message);
    }
}

final class DowngradeError extends \RuntimeException
{
}

final class RecordContext
{
    public function __construct(
        public readonly string $tenant,
        public readonly string $purpose,
        public readonly string $table,
        public readonly string $recordId,
        public readonly string $field = '',
        public readonly int $schemaVersion = 1,
    ) {
    }

    public function aad(): string
    {
        $out = 'EGAAD1';
        foreach ([$this->tenant, $this->purpose, $this->table, $this->recordId, $this->field,
                  (string) $this->schemaVersion] as $part) {
            $out .= Envelope::lp($part);
        }
        return $out;
    }
}

final class Keyring
{
    /** @var array<string,string> */
    private array $keys;

    /** @param array<string,string> $keys kid => 32 raw bytes */
    public function __construct(array $keys, public string $current)
    {
        if (!isset($keys[$current])) {
            throw new \InvalidArgumentException('current key id not in keyring');
        }
        foreach ($keys as $kid => $key) {
            if (strlen($key) !== 32) {
                throw new \InvalidArgumentException('root keys must be 32 bytes');
            }
            $len = strlen((string) $kid);
            if ($len < 1 || $len > 255) {
                throw new \InvalidArgumentException('bad key id');
            }
        }
        $this->keys = $keys;
    }

    public function derive(string $kid, string $purpose, string $tenant, int $alg): string
    {
        if (!isset($this->keys[$kid])) {
            throw new DecryptError();
        }
        $info = 'encryptoglyph/dek/v2' . Envelope::lp($purpose) . Envelope::lp($tenant) . chr($alg);
        return hash_hkdf('sha256', $this->keys[$kid], 32, $info, 'encryptoglyph/hkdf-salt/v2');
    }
}

final class Envelope
{
    public const VERSION_LEGACY = 1;
    public const VERSION_V2 = 2;
    public const VERSION_V3 = 3;
    private const NONCE = [1 => 12, 2 => 24, 3 => 24];
    private const VERSION_ALG = [1 => 1, 2 => 2, 3 => 3];

    public static function lp(string $bytes): string
    {
        return pack('N', strlen($bytes)) . $bytes;
    }

    private static function header(int $version, int $alg, string $kid, string $nonce): string
    {
        return 'EG' . chr($version) . chr($alg) . chr(strlen($kid)) . $kid . $nonce;
    }

    /** @return array{0:int,1:int,2:string,3:string,4:string,5:string} version, alg, kid, nonce, header, body */
    public static function parseHeader(string $blob): array
    {
        if (strlen($blob) < 5 || substr($blob, 0, 2) !== 'EG') {
            throw new DecryptError();
        }
        $version = ord($blob[2]);
        $alg = ord($blob[3]);
        $klen = ord($blob[4]);
        if ((self::VERSION_ALG[$version] ?? -1) !== $alg) {
            throw new DecryptError();
        }
        $kid = substr($blob, 5, $klen);
        $n = self::NONCE[$alg];
        $off = 5 + $klen;
        $nonce = substr($blob, $off, $n);
        $extra = $alg === 3 ? 32 : 0;
        if (strlen($kid) !== $klen || strlen($nonce) !== $n || strlen($blob) < $off + $n + $extra + 16) {
            throw new DecryptError();
        }
        return [$version, $alg, $kid, $nonce, substr($blob, 0, $off + $n), substr($blob, $off + $n)];
    }

    /** @return array{0:string,1:string} enc key, commit key */
    private static function commitKeys(string $dek, string $nonce): array
    {
        return [
            hash_hkdf('sha256', $dek, 32, 'encryptoglyph/v3/enc', $nonce),
            hash_hkdf('sha256', $dek, 32, 'encryptoglyph/v3/commit', $nonce),
        ];
    }

    public static function encrypt(Keyring $ring, RecordContext $ctx, string $plaintext): string
    {
        return self::encryptWithNonce($ring, $ctx, $plaintext, random_bytes(24));
    }

    /** Known-answer tests only. Nonce reuse under one key destroys confidentiality. */
    public static function encryptWithNonce(Keyring $ring, RecordContext $ctx, string $plaintext, string $nonce): string
    {
        if (strlen($nonce) !== 24) {
            throw new \InvalidArgumentException('nonce must be 24 bytes');
        }
        $dek = $ring->derive($ring->current, $ctx->purpose, $ctx->tenant, 3);
        $hdr = self::header(self::VERSION_V3, 3, $ring->current, $nonce);
        $aad = $hdr . $ctx->aad();
        [$enc, $commit] = self::commitKeys($dek, $nonce);
        $ct = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($plaintext, $aad, $nonce, $enc);
        return $hdr . hash_hmac('sha256', 'EGCMT1' . $aad, $commit, true) . $ct;
    }

    public static function decrypt(Keyring $ring, RecordContext $ctx, string $blob, int $minVersion = self::VERSION_LEGACY): string
    {
        [$version, $alg, $kid, $nonce, $hdr, $body] = self::parseHeader($blob);
        if ($version < $minVersion) {
            throw new DowngradeError('envelope version below minimum');
        }
        $key = $ring->derive($kid, $ctx->purpose, $ctx->tenant, $alg);
        $aad = $hdr . $ctx->aad();
        if ($alg === 3) {
            [$enc, $commit] = self::commitKeys($key, $nonce);
            $opened = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(substr($body, 32), $aad, $nonce, $enc);
            $ok = hash_equals(hash_hmac('sha256', 'EGCMT1' . $aad, $commit, true), substr($body, 0, 32));
            if ($opened === false || !$ok) {
                throw new DecryptError();
            }
            return $opened;
        }
        if ($alg === 2) {
            $opened = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($body, $aad, $nonce, $key);
        } else {
            $tag = substr($body, -16);
            $opened = openssl_decrypt(substr($body, 0, -16), 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, $aad);
        }
        if ($opened === false) {
            throw new DecryptError();
        }
        return $opened;
    }

    public static function needsRewrap(Keyring $ring, string $blob): bool
    {
        [$version, , $kid] = self::parseHeader($blob);
        return $version < self::VERSION_V3 || $kid !== $ring->current;
    }

    public static function rewrap(Keyring $ring, RecordContext $ctx, string $blob): string
    {
        return self::encrypt($ring, $ctx, self::decrypt($ring, $ctx, $blob));
    }

    public static function blindIndex(string $key, string $tenant, string $field, string $value, int $length = 16): string
    {
        $norm = strtolower(preg_replace('/\s+/u', ' ', trim($value)) ?? '');
        $mac = hash_hmac('sha256', 'EGBI1' . self::lp($tenant) . self::lp($field) . $norm, $key, true);
        return substr($mac, 0, $length);
    }

    public static function fingerprint(string $key): string
    {
        return substr(hash('sha256', 'encryptoglyph/key-fingerprint/v1' . $key), 0, 32);
    }
}
