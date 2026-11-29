<?php
// php sdk/php/tests/vectors_test.php  -> exit 0 when every check passes (EG-10).
declare(strict_types=1);

require __DIR__ . '/../src/Envelope.php';
require __DIR__ . '/../src/ServiceClient.php';

use GoDesk\Encryptoglyph\{DecryptError, DowngradeError, Envelope, Keyring, RecordContext, ServiceClient, ServiceError};

$fails = 0;
function check(string $name, bool $ok): void
{
    global $fails;
    echo ($ok ? 'ok   ' : 'FAIL ') . $name . "\n";
    $fails += $ok ? 0 : 1;
}
function throws(callable $fn, string $class): bool
{
    try { $fn(); } catch (\Throwable $e) { return $e instanceof $class; }
    return false;
}

$v = json_decode((string) file_get_contents(__DIR__ . '/../../../testvectors/envelope.json'), true);
$ring = new Keyring([$v['kid'] => hex2bin($v['key_hex'])], $v['kid']);
$ctx = new RecordContext(...$v['ctx']);
foreach (['v3_hex', 'v2_hex', 'v1_hex'] as $name) {
    check("decrypts $name", Envelope::decrypt($ring, $ctx, hex2bin($v[$name])) === $v['plaintext']);
}
$v3 = hex2bin($v['v3_hex']);
$nonce = Envelope::parseHeader($v3)[3];
check('reseals v3 byte for byte', Envelope::encryptWithNonce($ring, $ctx, $v['plaintext'], $nonce) === $v3);
check('blind index', bin2hex(Envelope::blindIndex(hex2bin($v['key_hex']), 'tenant-a', 'email', 'Foo@Example.com')) === $v['blind_index_hex']);

$blob = Envelope::encrypt($ring, $ctx, 'round trip');
check('round trip', Envelope::decrypt($ring, $ctx, $blob) === 'round trip');
check('unique nonces', Envelope::encrypt($ring, $ctx, 'x') !== Envelope::encrypt($ring, $ctx, 'x'));
$moved = new RecordContext('tenant-a', 'field-enc', 'users', '43', 'ssn', 1);
check('wrong record fails', throws(fn () => Envelope::decrypt($ring, $moved, $blob), DecryptError::class));
$bad = $blob; $bad[strlen($bad) - 1] = chr(ord($bad[strlen($bad) - 1]) ^ 1);
check('tamper fails', throws(fn () => Envelope::decrypt($ring, $ctx, $bad), DecryptError::class));
check('downgrade refused', throws(fn () => Envelope::decrypt($ring, $ctx, hex2bin($v['v1_hex']), 3), DowngradeError::class));
check('v1 needs rewrap', Envelope::needsRewrap($ring, hex2bin($v['v1_hex'])));
$next = new Keyring([$v['kid'] => hex2bin($v['key_hex']), 'kv2' => random_bytes(32)], 'kv2');
$re = Envelope::rewrap($next, $ctx, hex2bin($v['v2_hex']));
check('rewrap moves to current kid', Envelope::parseHeader($re)[2] === 'kv2' && Envelope::decrypt($next, $ctx, $re) === $v['plaintext']);
check('client rejects bad token', throws(fn () => new ServiceClient('http://x', 'nope'), \InvalidArgumentException::class));
check('client reports unreachable', throws(fn () => (new ServiceClient('http://127.0.0.1:9', 'egs_x_y', timeout: 0.5))->whoami(), ServiceError::class));

echo $fails === 0 ? "all PHP checks passed\n" : "$fails failed\n";
exit($fails === 0 ? 0 : 1);
