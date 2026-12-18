<?php

declare(strict_types=1);

namespace GuardGo\WordPress;

use GuardGo\Shield\Config;

/**
 * Halaman admin Guard Go: status Shield, mode, kejadian terbaru, dan
 * daftar IP yang diblokir.
 */
final class AdminPage
{
    private const SLUG = 'guard-go';
    private const CAPABILITY = 'manage_options';

    private Context $context;

    public function __construct(Context $context)
    {
        $this->context = $context;
    }

    public function register(): void
    {
        add_action('admin_menu', [$this, 'addMenu']);
        add_action('admin_post_guardgo_set_mode', [$this, 'handleSetMode']);
        add_action('admin_post_guardgo_unblock_ip', [$this, 'handleUnblock']);
        add_action('admin_post_guardgo_block_ip', [$this, 'handleBlock']);
        add_action('admin_post_guardgo_reinstall', [$this, 'handleReinstall']);
        add_action('admin_notices', [$this, 'shieldNotice']);
    }

    public function addMenu(): void
    {
        add_menu_page(
            __('Guard Go', 'guard-go'),
            __('Guard Go', 'guard-go'),
            self::CAPABILITY,
            self::SLUG,
            [$this, 'render'],
            'dashicons-shield',
            80
        );
    }

    public function shieldNotice(): void
    {
        if (!current_user_can(self::CAPABILITY) || defined('GUARDGO_SHIELD_LOADED')) {
            return;
        }
        echo '<div class="notice notice-error"><p>'
            . esc_html__('Guard Go: Shield tidak aktif di request ini. Buka menu Guard Go lalu klik "Pasang ulang pemuat Shield".', 'guard-go')
            . '</p></div>';
    }

    public function render(): void
    {
        if (!current_user_can(self::CAPABILITY)) {
            wp_die(esc_html__('Anda tidak punya izin membuka halaman ini.', 'guard-go'));
        }
        $now = time();
        $config = $this->context->config();
        $mode = $config->effectiveMode($now);
        $via = defined('GUARDGO_SHIELD_VIA') ? (string) constant('GUARDGO_SHIELD_VIA') : '';
        $installer = $this->context->installer();
        $prepend = $installer->prependStatus();
        $events = $this->context->log->recent(50, $now);
        $blocks = $this->context->store->activeBlocks($now);
        // Hanya kunci pesan status untuk ditampilkan, tidak mengubah data.
        $notice = isset($_GET['guardgo_notice']) ? sanitize_key(wp_unslash((string) $_GET['guardgo_notice'])) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended

        echo '<div class="wrap"><h1>' . esc_html__('Guard Go', 'guard-go') . '</h1>';
        $this->renderNotice($notice);

        echo '<h2>' . esc_html__('Status Shield', 'guard-go') . '</h2>';
        echo '<table class="widefat striped" style="max-width:760px"><tbody>';
        $this->row(__('Mode', 'guard-go'), $this->modeLabel($mode));
        if ($config->string('mode') === Config::MODE_LEARNING && $config->int('learning_until') > $now) {
            $this->row(__('Blokir penuh aktif pada', 'guard-go'), wp_date('j F Y H:i', $config->int('learning_until')) ?: '');
        }
        $this->row(__('Shield dimuat lewat', 'guard-go'), $this->viaLabel($via));
        $this->row(__('Status .user.ini', 'guard-go'), $this->prependLabel($prepend));
        $this->row(__('Folder data', 'guard-go'), $this->context->dataDir);
        $this->row(__('IP Anda terdeteksi sebagai', 'guard-go'), $this->context->clientIp());
        echo '</tbody></table>';

        echo '<h2>' . esc_html__('Ubah mode', 'guard-go') . '</h2>';
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
        wp_nonce_field('guardgo_set_mode');
        echo '<input type="hidden" name="action" value="guardgo_set_mode">';
        echo '<select name="mode">';
        foreach ([Config::MODE_LEARNING, Config::MODE_ENFORCE, Config::MODE_OFF] as $option) {
            echo '<option value="' . esc_attr($option) . '"' . selected($config->string('mode'), $option, false) . '>'
                . esc_html($this->modeLabel($option)) . '</option>';
        }
        echo '</select> ';
        submit_button(__('Simpan mode', 'guard-go'), 'primary', 'submit', false);
        echo '<p class="description">' . esc_html__('Mode belajar mencatat tanpa memblokir selama 7 hari agar pengunjung sah tidak ikut terblokir.', 'guard-go') . '</p>';
        echo '</form>';

        echo '<h2>' . esc_html__('IP yang diblokir', 'guard-go') . '</h2>';
        $this->renderBlocks($blocks);

        echo '<h2>' . esc_html__('Blokir IP manual', 'guard-go') . '</h2>';
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
        wp_nonce_field('guardgo_block_ip');
        echo '<input type="hidden" name="action" value="guardgo_block_ip">';
        echo '<input type="text" name="ip" placeholder="203.0.113.10" class="regular-text"> ';
        echo '<select name="hours"><option value="1">1 jam</option><option value="24" selected>24 jam</option><option value="168">7 hari</option></select> ';
        submit_button(__('Blokir', 'guard-go'), 'secondary', 'submit', false);
        echo '</form>';

        echo '<h2>' . esc_html__('Kejadian terbaru', 'guard-go') . '</h2>';
        $this->renderEvents($events);

        echo '<h2>' . esc_html__('Pemeliharaan', 'guard-go') . '</h2>';
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
        wp_nonce_field('guardgo_reinstall');
        echo '<input type="hidden" name="action" value="guardgo_reinstall">';
        submit_button(__('Pasang ulang pemuat Shield', 'guard-go'), 'secondary', 'submit', false);
        echo '</form></div>';
    }

    public function handleSetMode(): void
    {
        $this->requireCapability();
        check_admin_referer('guardgo_set_mode');
        $mode = isset($_POST['mode']) ? sanitize_key(wp_unslash((string) $_POST['mode'])) : '';
        if (!in_array($mode, [Config::MODE_LEARNING, Config::MODE_ENFORCE, Config::MODE_OFF], true)) {
            $this->redirect('invalid');
        }
        $config = $this->context->config();
        $changes = ['mode' => $mode];
        if ($mode === Config::MODE_LEARNING && $config->int('learning_until') <= time()) {
            $changes['learning_until'] = time() + Config::LEARNING_DAYS * 86400;
        }
        $saved = $this->context->saveConfig($config->with($changes));
        $this->context->log->write(['action' => 'mode_changed', 'mode' => $mode, 'user' => get_current_user_id()], time());
        $this->redirect($saved ? 'mode_saved' : 'save_failed');
    }

    public function handleUnblock(): void
    {
        $this->requireCapability();
        check_admin_referer('guardgo_unblock_ip');
        $ip = self::validIp(isset($_POST['ip']) ? sanitize_text_field(wp_unslash((string) $_POST['ip'])) : '');
        if ($ip === '') {
            $this->redirect('invalid');
        }
        $this->context->store->unblockIp($ip);
        $this->context->log->write(['action' => 'ip_unblocked', 'ip' => $ip, 'user' => get_current_user_id()], time());
        $this->redirect('unblocked');
    }

    public function handleBlock(): void
    {
        $this->requireCapability();
        check_admin_referer('guardgo_block_ip');
        $ip = self::validIp(isset($_POST['ip']) ? sanitize_text_field(wp_unslash((string) $_POST['ip'])) : '');
        $hours = isset($_POST['hours']) ? absint(wp_unslash((string) $_POST['hours'])) : 24;
        $hours = in_array($hours, [1, 24, 168], true) ? $hours : 24;
        if ($ip === '' || $ip === $this->context->clientIp()) {
            $this->redirect('invalid');
        }
        $now = time();
        $this->context->store->blockIp($ip, $now + $hours * 3600, 'manual', $now);
        $this->context->log->write(['action' => 'ip_blocked', 'reason' => 'manual', 'ip' => $ip, 'user' => get_current_user_id()], $now);
        $this->redirect('blocked');
    }

    public function handleReinstall(): void
    {
        $this->requireCapability();
        check_admin_referer('guardgo_reinstall');
        $result = $this->context->installer()->install(time());
        $this->context->log->write(['action' => 'loader_reinstalled', 'prepend' => $result['prepend'], 'user' => get_current_user_id()], time());
        $this->redirect('reinstalled');
    }

    private function requireCapability(): void
    {
        if (!current_user_can(self::CAPABILITY)) {
            wp_die(esc_html__('Anda tidak punya izin melakukan tindakan ini.', 'guard-go'), '', ['response' => 403]);
        }
    }

    private static function validIp(string $raw): string
    {
        return filter_var($raw, FILTER_VALIDATE_IP) !== false ? $raw : '';
    }

    private function redirect(string $notice): void
    {
        wp_safe_redirect(add_query_arg(['page' => self::SLUG, 'guardgo_notice' => $notice], admin_url('admin.php')));
        exit;
    }

    private function renderNotice(string $notice): void
    {
        $messages = [
            'mode_saved' => [__('Mode disimpan.', 'guard-go'), 'success'],
            'unblocked' => [__('IP dibuka blokirnya.', 'guard-go'), 'success'],
            'blocked' => [__('IP diblokir.', 'guard-go'), 'success'],
            'reinstalled' => [__('Pemuat Shield dipasang ulang.', 'guard-go'), 'success'],
            'invalid' => [__('Input tidak valid. IP Anda sendiri tidak bisa diblokir dari sini.', 'guard-go'), 'error'],
            'save_failed' => [__('Gagal menyimpan. Periksa izin tulis folder data.', 'guard-go'), 'error'],
        ];
        if (!isset($messages[$notice])) {
            return;
        }
        [$text, $type] = $messages[$notice];
        echo '<div class="notice notice-' . esc_attr($type) . ' is-dismissible"><p>' . esc_html($text) . '</p></div>';
    }

    /**
     * @param array<string,array{until:int,reason:string,at:int}> $blocks
     */
    private function renderBlocks(array $blocks): void
    {
        if ($blocks === []) {
            echo '<p>' . esc_html__('Tidak ada IP yang sedang diblokir.', 'guard-go') . '</p>';
            return;
        }
        echo '<table class="widefat striped" style="max-width:760px"><thead><tr>'
            . '<th>' . esc_html__('IP', 'guard-go') . '</th>'
            . '<th>' . esc_html__('Alasan', 'guard-go') . '</th>'
            . '<th>' . esc_html__('Sampai', 'guard-go') . '</th><th></th></tr></thead><tbody>';
        foreach ($blocks as $ip => $block) {
            echo '<tr><td><code>' . esc_html($ip) . '</code></td>'
                . '<td>' . esc_html($block['reason']) . '</td>'
                . '<td>' . esc_html(wp_date('j M Y H:i', $block['until']) ?: '') . '</td><td>'
                . '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
            wp_nonce_field('guardgo_unblock_ip');
            echo '<input type="hidden" name="action" value="guardgo_unblock_ip">'
                . '<input type="hidden" name="ip" value="' . esc_attr($ip) . '">';
            submit_button(__('Buka blokir', 'guard-go'), 'small', 'submit', false);
            echo '</form></td></tr>';
        }
        echo '</tbody></table>';
    }

    /**
     * @param list<array<string,mixed>> $events
     */
    private function renderEvents(array $events): void
    {
        if ($events === []) {
            echo '<p>' . esc_html__('Belum ada kejadian.', 'guard-go') . '</p>';
            return;
        }
        echo '<table class="widefat striped"><thead><tr>'
            . '<th>' . esc_html__('Waktu', 'guard-go') . '</th>'
            . '<th>' . esc_html__('Aksi', 'guard-go') . '</th>'
            . '<th>' . esc_html__('IP', 'guard-go') . '</th>'
            . '<th>' . esc_html__('Aturan', 'guard-go') . '</th>'
            . '<th>' . esc_html__('URL', 'guard-go') . '</th>'
            . '<th>' . esc_html__('Referensi', 'guard-go') . '</th></tr></thead><tbody>';
        foreach ($events as $event) {
            $time = isset($event['time']) && is_int($event['time']) ? (wp_date('j M H:i:s', $event['time']) ?: '') : '';
            $rules = isset($event['rules']) && is_array($event['rules']) ? implode(', ', array_filter($event['rules'], 'is_string')) : '';
            echo '<tr>'
                . '<td>' . esc_html($time) . '</td>'
                . '<td>' . esc_html($this->scalar($event, 'action')) . '</td>'
                . '<td><code>' . esc_html($this->scalar($event, 'ip')) . '</code></td>'
                . '<td>' . esc_html($rules !== '' ? $rules : $this->scalar($event, 'reason')) . '</td>'
                . '<td style="word-break:break-all">' . esc_html($this->scalar($event, 'uri')) . '</td>'
                . '<td><code>' . esc_html($this->scalar($event, 'ref')) . '</code></td>'
                . '</tr>';
        }
        echo '</tbody></table>';
    }

    /**
     * @param array<string,mixed> $event
     */
    private function scalar(array $event, string $key): string
    {
        $value = $event[$key] ?? '';
        return is_scalar($value) ? (string) $value : '';
    }

    private function row(string $label, string $value): void
    {
        echo '<tr><th scope="row" style="width:240px">' . esc_html($label) . '</th><td>' . esc_html($value) . '</td></tr>';
    }

    private function modeLabel(string $mode): string
    {
        switch ($mode) {
            case Config::MODE_LEARNING:
                return __('Belajar (catat, tidak memblokir)', 'guard-go');
            case Config::MODE_ENFORCE:
                return __('Blokir penuh', 'guard-go');
            case Config::MODE_OFF:
                return __('Nonaktif', 'guard-go');
        }
        return $mode;
    }

    private function viaLabel(string $via): string
    {
        if ($via === 'prepend') {
            return __('auto_prepend_file (mode utama)', 'guard-go');
        }
        if ($via === 'mu-plugin') {
            return __('must-use plugin (mode cadangan)', 'guard-go');
        }
        return __('Tidak aktif', 'guard-go');
    }

    private function prependLabel(string $status): string
    {
        switch ($status) {
            case Installer::PREPEND_INSTALLED:
                return __('Terpasang (aktif dalam beberapa menit setelah cache PHP diperbarui)', 'guard-go');
            case Installer::PREPEND_CONFLICT:
                return __('Dipakai plugin lain; Shield memakai mode cadangan', 'guard-go');
        }
        return __('Belum terpasang', 'guard-go');
    }
}
