<?php

/**
 * Plugin Name:       Guard Go
 * Plugin URI:        https://github.com/MuBiinnz/Guard-X
 * Description:       Perlindungan berlapis: firewall di dalam situs, anti brute force, deteksi pengintaian, dan pencatatan aktivitas.
 * Version:           0.1.0
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            PT Webekspres Teknologi Indonesia
 * Author URI:        https://webekspres.id
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       guard-go
 *
 * @package GuardGo
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GUARDGO_VERSION', '0.1.0');
define('GUARDGO_PLUGIN_FILE', __FILE__);

if (PHP_VERSION_ID < 70400) {
    add_action(
        'admin_notices',
        static function (): void {
            echo '<div class="notice notice-error"><p>'
                . esc_html__('Guard Go membutuhkan PHP 7.4 atau lebih baru.', 'guard-go')
                . '</p></div>';
        }
    );
    return;
}

require_once __DIR__ . '/src/autoload.php';

\GuardGo\WordPress\Plugin::boot(__FILE__);
