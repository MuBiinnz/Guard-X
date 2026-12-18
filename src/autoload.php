<?php

/**
 * Autoloader ringan untuk Guard Go.
 *
 * Shield dimuat sebelum WordPress (auto_prepend_file), jadi tidak boleh
 * bergantung pada Composer di produksi.
 *
 * @package GuardGo
 */

declare(strict_types=1);

if (!defined('GUARDGO_AUTOLOAD_REGISTERED')) {
    define('GUARDGO_AUTOLOAD_REGISTERED', true);

    spl_autoload_register(
        static function (string $class): void {
            $prefix = 'GuardGo\\';
            if (strncmp($class, $prefix, strlen($prefix)) !== 0) {
                return;
            }
            $relative = substr($class, strlen($prefix));
            if (preg_match('~^[A-Za-z0-9_\\\\]+$~', $relative) !== 1) {
                return;
            }
            $file = __DIR__ . '/' . str_replace('\\', '/', $relative) . '.php';
            if (is_file($file)) {
                require_once $file;
            }
        }
    );
}
