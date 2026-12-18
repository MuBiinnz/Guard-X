<?php

/**
 * Guard Go Shield: dimuat sebelum WordPress lewat auto_prepend_file
 * (mode utama) atau must-use plugin (mode cadangan).
 *
 * File ini sengaja kecil dan fail-open: error apa pun tidak boleh membuat
 * situs berhenti melayani pengunjung.
 *
 * @package GuardGo
 */

if (defined('GUARDGO_SHIELD_LOADED')) {
    return;
}
define('GUARDGO_SHIELD_LOADED', true);
if (!defined('GUARDGO_SHIELD_VIA')) {
    define('GUARDGO_SHIELD_VIA', 'prepend');
}

if (PHP_SAPI === 'cli' || PHP_VERSION_ID < 70400) {
    return;
}

(static function (): void {
    try {
        $pluginDir = dirname(__DIR__);
        require_once $pluginDir . '/src/autoload.php';
        \GuardGo\Shield\Bootstrap::run($pluginDir);
    } catch (\Throwable $error) {
        if (function_exists('error_log')) {
            @error_log('[Guard Go] Shield fail-open: ' . $error->getMessage());
        }
    }
})();
