<?php

declare(strict_types=1);

namespace GuardGo\Shield;

/**
 * Menentukan IP asli pengunjung. Header CF-Connecting-IP hanya dipercaya bila
 * koneksi benar-benar datang dari rentang IP Cloudflare, sehingga header palsu
 * dari penyerang diabaikan.
 */
final class IpResolver
{
    /** @var list<string> */
    private array $trustedRanges;
    private bool $trustCloudflare;

    /**
     * @param list<string> $trustedRanges
     */
    public function __construct(array $trustedRanges, bool $trustCloudflare = true)
    {
        $this->trustedRanges = $trustedRanges;
        $this->trustCloudflare = $trustCloudflare;
    }

    /**
     * @param array<mixed> $server
     */
    public function resolve(array $server): string
    {
        $remote = isset($server['REMOTE_ADDR']) && is_string($server['REMOTE_ADDR']) ? trim($server['REMOTE_ADDR']) : '';
        if (filter_var($remote, FILTER_VALIDATE_IP) === false) {
            $remote = '0.0.0.0';
        }
        if (!$this->trustCloudflare) {
            return $remote;
        }
        $header = $server['HTTP_CF_CONNECTING_IP'] ?? null;
        if (!is_string($header) || $header === '') {
            return $remote;
        }
        if (!self::inAnyRange($remote, $this->trustedRanges)) {
            return $remote;
        }
        $candidate = trim($header);
        return filter_var($candidate, FILTER_VALIDATE_IP) !== false ? $candidate : $remote;
    }

    /**
     * @param list<string> $ranges
     */
    public static function inAnyRange(string $ip, array $ranges): bool
    {
        foreach ($ranges as $range) {
            if (self::inRange($ip, $range)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Cocokkan IP dengan CIDR (IPv4/IPv6) atau IP tunggal.
     */
    public static function inRange(string $ip, string $range): bool
    {
        $parts = explode('/', $range, 2);
        $ipBin = @inet_pton($ip);
        $netBin = @inet_pton($parts[0]);
        if ($ipBin === false || $netBin === false || strlen($ipBin) !== strlen($netBin)) {
            return false;
        }
        $maxBits = strlen($ipBin) * 8;
        if (!isset($parts[1])) {
            $bits = $maxBits;
        } elseif (ctype_digit($parts[1])) {
            $bits = (int) $parts[1];
        } else {
            return false;
        }
        if ($bits < 0 || $bits > $maxBits) {
            return false;
        }
        $bytes = intdiv($bits, 8);
        $remainder = $bits % 8;
        if ($bytes > 0 && substr($ipBin, 0, $bytes) !== substr($netBin, 0, $bytes)) {
            return false;
        }
        if ($remainder === 0) {
            return true;
        }
        $mask = (0xFF << (8 - $remainder)) & 0xFF;
        return (ord($ipBin[$bytes]) & $mask) === (ord($netBin[$bytes]) & $mask);
    }
}
