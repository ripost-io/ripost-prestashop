<?php
/**
 * Tests de la signature avec nonce (RipostAuth::verifyV2) et du refus des
 * nonces rejoués (RipostNonceStore). Exécution : php tests/test_auth_nonce.php
 */
define('_PS_VERSION_', '8.2.0');

require __DIR__ . '/../ripost/classes/RipostAuth.php';
require __DIR__ . '/../ripost/classes/RipostNonceStore.php';

$failures = 0;
function check($name, $ok)
{
    global $failures;
    echo ($ok ? 'ok   ' : 'ÉCHEC') . ' ' . $name . "\n";
    if (!$ok) {
        ++$failures;
    }
}

$secret = str_repeat('ab', 32);
$body = '{"action":"ping"}';
$now = 1764800000;
$ts = (string) $now;
$nonce = str_repeat('c', 32);
$sig = RipostAuth::computeSignatureV2($ts, $nonce, $body, $secret);

check('signature avec nonce acceptée', RipostAuth::verifyV2($ts, $nonce, $sig, $body, $secret, $now));
check('nonce modifié refusé', !RipostAuth::verifyV2($ts, str_repeat('d', 32), $sig, $body, $secret, $now));
check('corps modifié refusé', !RipostAuth::verifyV2($ts, $nonce, $sig, '{"action":"rollback"}', $secret, $now));
check('sans nonce refusé', !RipostAuth::verifyV2($ts, null, $sig, $body, $secret, $now));
check('nonce mal formé refusé', !RipostAuth::verifyV2($ts, 'abc', $sig, $body, $secret, $now));
check('horodatage hors fenêtre refusé', !RipostAuth::verifyV2($ts, $nonce, $sig, $body, $secret, $now + 301));
check(
    'ancienne signature sans nonce refusée',
    !RipostAuth::verifyV2($ts, $nonce, RipostAuth::computeSignature($ts, $body, $secret), $body, $secret, $now)
);

$dir = sys_get_temp_dir() . '/ripost_nonces_' . bin2hex(random_bytes(4));
mkdir($dir, 0755, true);
$store = new RipostNonceStore($dir);
check('premier usage du nonce accepté', $store->claim($nonce, $now));
check('nonce rejoué refusé', !$store->claim($nonce, $now + 10));
check('autre nonce accepté', $store->claim(str_repeat('e', 32), $now + 10));
touch($dir . '/' . $nonce, $now - 1000);
$store->claim(str_repeat('f', 32), $now);
check('nonce expiré purgé', !file_exists($dir . '/' . $nonce));
check('dossier absent : refus', !(new RipostNonceStore($dir . '/absent'))->claim(str_repeat('1', 32), $now));

echo $failures === 0 ? "\nTous les tests passent.\n" : "\n$failures échec(s).\n";
exit($failures === 0 ? 0 : 1);
