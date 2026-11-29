# Encryptoglyph for PHP (EG-10)

Envelope v1/v2/v3 (read) and v3 (write) plus the `/v2` service client, for Hostrack
(FOSSBilling) and other PHP apps. Needs PHP 8.1+ with `sodium` and `openssl` (both default).

```php
use GoDesk\Encryptoglyph\{Envelope, Keyring, RecordContext, ServiceClient};

$eg = new ServiceClient(getenv('EG_URL'), tokenFile: '/run/secrets/eg-token');
$eg->ensureKey('hostrack/secrets', 'hostrack', 'secrets', 90);
$ct = $eg->wrap('hostrack/secrets', $smtpPassword, ['table' => 'settings', 'record_id' => '7', 'field' => 'smtp_password']);
```

Tests: `php tests/vectors_test.php` (shared `testvectors/envelope.json`, run in CI) and
`tests/live_test.php` against a running eg-api (`EG_URL`, `EG_TOKEN_FILE`).
Unwrapped DEKs are cached per process (`dekCacheTtl`, default 300 s).
