<?php

declare(strict_types=1);

namespace GuardGo\Shield;

use GuardGo\Store\EventLog;
use GuardGo\Store\FileStore;

/**
 * Kebijakan anti brute force, terpisah dari WordPress agar bisa diuji.
 *
 * - 5 login gagal dari satu IP dalam 5 menit: IP diblokir 1 jam.
 * - 20 login gagal ke satu akun dalam 5 menit (dari IP mana pun): akun
 *   dikunci 30 menit, termasuk untuk password yang benar.
 */
final class BruteForcePolicy
{
    private Config $config;
    private FileStore $store;
    private EventLog $log;

    public function __construct(Config $config, FileStore $store, EventLog $log)
    {
        $this->config = $config;
        $this->store = $store;
        $this->log = $log;
    }

    /**
     * @return array{ip_blocked:bool,account_locked:bool,ip_failures:int,account_failures:int}
     */
    public function recordFailure(string $ip, string $username, int $now): array
    {
        $outcome = ['ip_blocked' => false, 'account_locked' => false, 'ip_failures' => 0, 'account_failures' => 0];
        $mode = $this->config->effectiveMode($now);
        if ($mode === Config::MODE_OFF || IpResolver::inAnyRange($ip, $this->config->stringList('ip_whitelist'))) {
            return $outcome;
        }
        $enforce = $mode === Config::MODE_ENFORCE;
        $account = self::normalizeUser($username);

        $outcome['ip_failures'] = $this->store->hit('login:ip:' . $ip, $this->config->int('bf_ip_window'), $now);
        if ($account !== '') {
            $outcome['account_failures'] = $this->store->hit('login:user:' . $account, $this->config->int('bf_account_window'), $now);
        }

        if ($outcome['ip_failures'] >= max(1, $this->config->int('bf_ip_max'))) {
            if ($enforce) {
                $outcome['ip_blocked'] = $this->store->blockIp($ip, $now + max(60, $this->config->int('bf_ip_block')), 'bruteforce', $now);
            }
            $this->log->write(
                [
                    'action' => $enforce ? 'ip_blocked' : 'would_block',
                    'reason' => 'bruteforce',
                    'ip' => $ip,
                    'failures' => $outcome['ip_failures'],
                ],
                $now
            );
        }

        if ($account !== '' && $outcome['account_failures'] >= max(1, $this->config->int('bf_account_max'))) {
            if ($enforce) {
                $outcome['account_locked'] = $this->store->setLock(
                    'account:' . $account,
                    $now + max(60, $this->config->int('bf_account_lock')),
                    'bruteforce'
                );
            }
            $this->log->write(
                [
                    'action' => $enforce ? 'account_locked' : 'would_lock_account',
                    'account_hash' => substr(sha1($account), 0, 12),
                    'ip' => $ip,
                    'failures' => $outcome['account_failures'],
                ],
                $now
            );
        }

        return $outcome;
    }

    public function accountLockedUntil(string $username, int $now): int
    {
        if ($this->config->effectiveMode($now) !== Config::MODE_ENFORCE) {
            return 0;
        }
        $account = self::normalizeUser($username);
        return $account === '' ? 0 : $this->store->lockedUntil('account:' . $account, $now);
    }

    public static function normalizeUser(string $username): string
    {
        return strtolower(trim(substr($username, 0, 191)));
    }
}
