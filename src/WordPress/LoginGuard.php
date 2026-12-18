<?php

declare(strict_types=1);

namespace GuardGo\WordPress;

/**
 * Menghubungkan kebijakan anti brute force ke hook login WordPress
 * (wp-login.php, XML-RPC, dan form login lain yang memakai wp_authenticate).
 */
final class LoginGuard
{
    private Context $context;

    public function __construct(Context $context)
    {
        $this->context = $context;
    }

    public function register(): void
    {
        add_action('wp_login_failed', [$this, 'onLoginFailed'], 10, 1);
        add_filter('authenticate', [$this, 'enforceLock'], 99, 2);
    }

    /**
     * @param mixed $login
     */
    public function onLoginFailed($login): void
    {
        try {
            $account = $this->canonicalLogin(is_string($login) ? $login : '');
            $this->context->bruteForce()->recordFailure($this->context->clientIp(), $account, time());
        } catch (\Throwable $error) {
            $this->context->log->write(['action' => 'error', 'where' => 'login_guard', 'message' => substr($error->getMessage(), 0, 300)], time());
        }
    }

    /**
     * Tolak login ke akun yang sedang dikunci, walau password benar.
     *
     * @param mixed $user
     * @param mixed $login
     * @return mixed
     */
    public function enforceLock($user, $login)
    {
        if (!is_string($login) || $login === '') {
            return $user;
        }
        try {
            $until = $this->context->bruteForce()->accountLockedUntil($this->canonicalLogin($login), time());
        } catch (\Throwable $error) {
            return $user;
        }
        if ($until <= 0) {
            return $user;
        }
        $minutes = (int) max(1, ceil(($until - time()) / 60));
        return new \WP_Error(
            'guardgo_account_locked',
            sprintf(
                /* translators: %d: minutes until the account unlocks */
                __('Akun ini dikunci sementara karena terlalu banyak percobaan login. Coba lagi dalam %d menit.', 'guard-go'),
                $minutes
            )
        );
    }

    /**
     * Samakan login dengan username agar email dan username dihitung sebagai
     * akun yang sama.
     */
    private function canonicalLogin(string $login): string
    {
        $login = trim($login);
        if ($login === '') {
            return '';
        }
        $field = strpos($login, '@') !== false ? 'email' : 'login';
        $user = get_user_by($field, $login);
        if ($user instanceof \WP_User) {
            return (string) $user->user_login;
        }
        return $login;
    }
}
