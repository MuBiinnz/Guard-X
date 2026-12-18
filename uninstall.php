<?php

/**
 * Dijalankan saat plugin dihapus dari WordPress: copot pemuat Shield lalu
 * hapus folder data Guard Go.
 *
 * @package GuardGo
 */

if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

require_once __DIR__ . '/src/autoload.php';

$guardgoContext = new \GuardGo\WordPress\Context(__DIR__ . '/guard-go.php');
$guardgoContext->installer()->uninstall();
\GuardGo\Store\Fs::removeTree($guardgoContext->dataDir, 'guard-go-data');
wp_clear_scheduled_hook(\GuardGo\WordPress\Plugin::CRON_HOOK);
