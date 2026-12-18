<?php

declare(strict_types=1);

namespace GuardGo\WordPress;

/**
 * Titik masuk Guard Go di sisi WordPress.
 */
final class Plugin
{
    public const CRON_HOOK = 'guardgo_daily_maintenance';

    private static ?Context $context = null;

    public static function boot(string $pluginFile): void
    {
        $context = self::context($pluginFile);

        register_activation_hook($pluginFile, [self::class, 'activate']);
        register_deactivation_hook($pluginFile, [self::class, 'deactivate']);

        (new LoginGuard($context))->register();
        if (is_admin()) {
            (new AdminPage($context))->register();
        }
        add_action(self::CRON_HOOK, [self::class, 'maintenance']);
    }

    public static function context(?string $pluginFile = null): Context
    {
        if (self::$context === null) {
            self::$context = new Context($pluginFile ?? (defined('GUARDGO_PLUGIN_FILE') ? (string) constant('GUARDGO_PLUGIN_FILE') : ''));
        }
        return self::$context;
    }

    public static function activate(): void
    {
        $context = self::context();
        $result = $context->installer()->install(time());
        $context->log->write(['action' => 'activated', 'prepend' => $result['prepend'], 'notes' => $result['notes']], time());
        if (!wp_next_scheduled(self::CRON_HOOK)) {
            wp_schedule_event(time() + 3600, 'daily', self::CRON_HOOK);
        }
    }

    /**
     * Nonaktifkan plugin = copot semua pemuat Shield dengan aman.
     * Data, log, dan konfigurasi tetap disimpan.
     */
    public static function deactivate(): void
    {
        $context = self::context();
        $result = $context->installer()->uninstall();
        $context->log->write(['action' => 'deactivated', 'user_ini_clean' => $result['user_ini_clean'], 'mu_plugin_removed' => $result['mu_plugin_removed']], time());
        wp_clear_scheduled_hook(self::CRON_HOOK);
    }

    public static function maintenance(): void
    {
        $context = self::context();
        $now = time();
        $context->log->gc($now);
        $context->store->gc($now);
    }
}
