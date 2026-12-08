<?php
/**
 * Tests de RipostBackoffice (parties pures : blocklist, routing d'op).
 * Exécution : php tests/test_backoffice.php
 *
 * Les opérations qui touchent PrestaShop (Module::enable/disable, cache) ne
 * sont pas exerçables hors PS ; elles sont vérifiées sur preprod lors de la
 * première intervention toggle_module. On teste ici les garde-fous et le
 * dispatch, qui sont la barrière de sécurité.
 */
define('_PS_VERSION_', '8.0.0');

// Stub minimal de Tools (strtolower).
class Tools
{
    public static function strtolower($s)
    {
        return mb_strtolower($s);
    }
}

require __DIR__ . '/../ripost/classes/RipostCompat.php';
require __DIR__ . '/../ripost/classes/RipostBackoffice.php';
require __DIR__ . '/../ripost/classes/RipostInstaller.php';

$failures = 0;
function check(string $name, bool $ok, string $detail = ''): void
{
    global $failures;
    if ($ok) {
        echo "ok: {$name}\n";
    } else {
        ++$failures;
        echo "ÉCHEC: {$name}" . ($detail !== '' ? " — {$detail}" : '') . "\n";
    }
}

/* ------------------------------------------------------------------ */
/* Blocklist — la barrière qui protège paiement + connecteur          */
/* ------------------------------------------------------------------ */
check('paiement bloqué (stripe_official)',
    RipostBackoffice::isBlockedModule('stripe_official') === true);
check('paiement bloqué (ps_checkout)',
    RipostBackoffice::isBlockedModule('ps_checkout') === true);
check('paiement bloqué (payplug)',
    RipostBackoffice::isBlockedModule('payplug') === true);
check('connecteur bloqué (ripost)',
    RipostBackoffice::isBlockedModule('ripost') === true);
check('casse ignorée (PayPal)',
    RipostBackoffice::isBlockedModule('PayPal') === true);
check('module normal autorisé (tm_bestsellers)',
    RipostBackoffice::isBlockedModule('tm_bestsellers') === false);
check('module normal autorisé (ps_imageslider)',
    RipostBackoffice::isBlockedModule('ps_imageslider') === false);

/* ------------------------------------------------------------------ */
/* Dispatch — op inconnue refusée en 400                              */
/* ------------------------------------------------------------------ */
$r = RipostBackoffice::run(['op' => 'reindex_everything', 'params' => []]);
check('op inconnue -> 400 unknown_backoffice_op',
    $r['ok'] === false && $r['status'] === 400
    && $r['error'] === 'unknown_backoffice_op');

// toggle_module avec nom invalide -> 400 (barrière avant tout accès PS).
$r = RipostBackoffice::run(['op' => 'toggle_module',
    'params' => ['module' => 'bad name!', 'enable' => false]]);
check('nom de module invalide -> 400',
    $r['ok'] === false && $r['status'] === 400
    && $r['error'] === 'invalid_module_name');

// toggle_module sur module de paiement -> 403 (avant tout accès PS).
$r = RipostBackoffice::run(['op' => 'toggle_module',
    'params' => ['module' => 'stripe_official', 'enable' => false]]);
check('module protégé -> 403 blocked_module',
    $r['ok'] === false && $r['status'] === 403
    && $r['error'] === 'blocked_module');

/* ------------------------------------------------------------------ */
/* RipostInstaller — bibliothèque : seuls les modules ripost_*        */
/* ------------------------------------------------------------------ */
check('module bibliothèque reconnu (ripost_imageopt)',
    RipostInstaller::isLibraryModule('ripost_imageopt') === true);
check('connecteur exclu de la bibliothèque (ripost)',
    RipostInstaller::isLibraryModule('ripost') === false);
check('module externe refusé (ps_imageslider)',
    RipostInstaller::isLibraryModule('ps_imageslider') === false);
check('module externe refusé (stripe_official)',
    RipostInstaller::isLibraryModule('stripe_official') === false);

// Modules adoptés : installables mais PAS « library ».
check('autoupgrade installable (adopté)',
    RipostInstaller::isInstallableModule('autoupgrade') === true
    && RipostInstaller::isLibraryModule('autoupgrade') === false);
check('gsitemap installable (adopté)',
    RipostInstaller::isInstallableModule('gsitemap') === true);
check('module externe non adopté refusé',
    RipostInstaller::isInstallableModule('stripe_official') === false);
check('ripost_ installable',
    RipostInstaller::isInstallableModule('ripost_imageopt') === true);

// install() : garde AVANT tout accès PrestaShop.
$r = RipostInstaller::install(['module_name' => 'ps_imageslider',
    'zip_url' => 'https://s3/x', 'sha256' => str_repeat('d', 64)]);
check('install refusée hors bibliothèque -> 403',
    $r['ok'] === false && $r['status'] === 403
    && $r['error'] === 'not_installable_module');

$r = RipostInstaller::install(['module_name' => 'ripost_imageopt',
    'zip_url' => '', 'sha256' => 'court']);
check('install paquet invalide -> 400',
    $r['ok'] === false && $r['status'] === 400
    && $r['error'] === 'invalid_package');

$r = RipostInstaller::uninstall(['module_name' => 'stripe_official']);
check('uninstall refusée hors bibliothèque -> 403',
    $r['ok'] === false && $r['status'] === 403);

// Routing via le dispatcher back-office.
$r = RipostBackoffice::run(['op' => 'install_module',
    'params' => ['module_name' => 'ps_imageslider', 'zip_url' => 'x',
                 'sha256' => str_repeat('d', 64)]]);
check('dispatch install_module -> garde bibliothèque',
    $r['ok'] === false && $r['error'] === 'not_installable_module');

/* ------------------------------------------------------------------ */
/* Remplacement de la double authentification (admintwofa)            */
/* ------------------------------------------------------------------ */
check('admintwofa remplaçable mais pas installable',
    RipostInstaller::isReplacedTwofaModule('admintwofa') === true
    && RipostInstaller::isInstallableModule('admintwofa') === false);
check('module quelconque non remplaçable',
    RipostInstaller::isReplacedTwofaModule('ps_imageslider') === false);

$r = RipostBackoffice::run(['op' => 'reinstall_module',
    'params' => ['module_name' => 'stripe_official']]);
check('reinstall_module refusé hors liste -> 403',
    $r['ok'] === false && $r['status'] === 403
    && $r['error'] === 'not_reinstallable_module');

exit($failures === 0 ? 0 : 1);
