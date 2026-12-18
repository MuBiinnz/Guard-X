<?php

declare(strict_types=1);

namespace GuardGo\Shield;

/**
 * Konfigurasi Shield. Nilai yang tidak valid selalu jatuh ke default yang aman.
 */
final class Config
{
    public const MODE_LEARNING = 'learning';
    public const MODE_ENFORCE = 'enforce';
    public const MODE_OFF = 'off';
    public const LEARNING_DAYS = 7;

    /** @var array<string,mixed> */
    private array $values;

    /**
     * @param array<string,mixed> $values
     */
    public function __construct(array $values = [])
    {
        $this->values = array_replace(self::defaults(), $values);
    }

    /**
     * @return array<string,mixed>
     */
    public static function defaults(): array
    {
        return [
            'mode' => self::MODE_LEARNING,
            'learning_until' => 0,
            'block_threshold' => 10,
            'max_body_bytes' => 262144,
            'max_value_bytes' => 65536,
            'max_inputs' => 500,
            'ip_whitelist' => [],
            'disabled_rules' => [],
            'skip_keys' => [
                'pwd',
                'pass',
                'pass1',
                'pass2',
                'password',
                'user_pass',
                'post_password',
                'password_current',
                'password_1',
                'password_2',
                'account_password',
            ],
            'skip_cookie_prefixes' => [
                'wordpress_logged_in_',
                'wordpress_sec_',
                'wordpress_test_cookie',
                'wp-settings-',
                'wp_woocommerce_session_',
                'woocommerce_',
                '_ga',
                '_gid',
                '_fbp',
            ],
            'bf_ip_max' => 5,
            'bf_ip_window' => 300,
            'bf_ip_block' => 3600,
            'bf_account_max' => 20,
            'bf_account_window' => 300,
            'bf_account_lock' => 1800,
            'recon_hits' => 3,
            'recon_window' => 600,
            'recon_block' => 3600,
            'trust_cloudflare' => true,
        ];
    }

    public function effectiveMode(int $now): string
    {
        $mode = $this->string('mode');
        if ($mode === self::MODE_OFF) {
            return self::MODE_OFF;
        }
        if ($mode === self::MODE_LEARNING) {
            $until = $this->int('learning_until');
            if ($until > 0 && $now >= $until) {
                return self::MODE_ENFORCE;
            }
            return self::MODE_LEARNING;
        }
        return self::MODE_ENFORCE;
    }

    public function int(string $key): int
    {
        $value = $this->values[$key] ?? null;
        if (is_int($value)) {
            return $value;
        }
        if (is_string($value) && ctype_digit($value)) {
            return (int) $value;
        }
        $default = self::defaults()[$key] ?? 0;
        return is_int($default) ? $default : 0;
    }

    public function bool(string $key): bool
    {
        $value = $this->values[$key] ?? null;
        if (is_bool($value)) {
            return $value;
        }
        $default = self::defaults()[$key] ?? false;
        return is_bool($default) ? $default : false;
    }

    public function string(string $key): string
    {
        $value = $this->values[$key] ?? null;
        if (is_string($value)) {
            return $value;
        }
        $default = self::defaults()[$key] ?? '';
        return is_string($default) ? $default : '';
    }

    /**
     * @return list<string>
     */
    public function stringList(string $key): array
    {
        $value = $this->values[$key] ?? null;
        if (!is_array($value)) {
            $value = self::defaults()[$key] ?? [];
        }
        $out = [];
        if (is_array($value)) {
            foreach ($value as $item) {
                if (is_string($item) && $item !== '') {
                    $out[] = $item;
                }
            }
        }
        return $out;
    }

    /**
     * @return array<string,mixed>
     */
    public function toArray(): array
    {
        return $this->values;
    }

    /**
     * @param array<string,mixed> $changes
     */
    public function with(array $changes): self
    {
        return new self(array_replace($this->values, $changes));
    }
}
