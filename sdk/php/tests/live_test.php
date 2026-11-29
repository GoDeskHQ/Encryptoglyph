<?php
// Live check against a running eg-api: EG_URL and EG_TOKEN_FILE (scripts/e2e-php.sh sets both).
declare(strict_types=1);
require __DIR__ . '/../src/Envelope.php';
require __DIR__ . '/../src/ServiceClient.php';

use GoDesk\Encryptoglyph\{Envelope, Keyring, RecordContext, ServiceClient, ServiceError};

$eg = new ServiceClient((string) getenv('EG_URL'), tokenFile: (string) getenv('EG_TOKEN_FILE'));
$eg->ensureKey('hostrack/secrets', 'hostrack', 'secrets', 90);
$ctx = ['table' => 'settings', 'record_id' => '7', 'field' => 'smtp_password'];
$ct = $eg->wrap('hostrack/secrets', 'p@ss', $ctx);
$open = $eg->unwrap('hostrack/secrets', $ct, $ctx);
assert($open['plaintext'] === 'p@ss' && $open['needs_rewrap'] === false) || exit(1);
$dk = $eg->datakey('hostrack/secrets', ['table' => 'invoices']);
$ring = new Keyring(['dek' => $dk['dek']], 'dek');
$rc = new RecordContext('hostrack', 'invoices', 'invoices', '1', 'notes');
$blob = Envelope::encrypt($ring, $rc, 'local data');
$again = $eg->decryptDatakey('hostrack/secrets', $dk['wrapped_dek'], ['table' => 'invoices']);
(Envelope::decrypt(new Keyring(['dek' => $again], 'dek'), $rc, $blob) === 'local data') || exit(2);
try {
    $eg->wrap('portkyl/seal', 'x');
    exit(3);
} catch (ServiceError $e) {
    ($e->status === 403) || exit(4);
}
echo "php live ok\n";
