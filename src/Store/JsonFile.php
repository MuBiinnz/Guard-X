<?php

declare(strict_types=1);

namespace GuardGo\Store;

/**
 * File data JSON yang diawali header PHP exit, sehingga isinya tidak pernah
 * tampil walau file diakses langsung lewat web.
 */
final class JsonFile
{
    public const HEADER = "<?php exit; ?>\n";

    /**
     * @return array<mixed>|null
     */
    public static function read(string $path): ?array
    {
        if (!is_file($path)) {
            return null;
        }
        $raw = @file_get_contents($path);
        if ($raw === false) {
            return null;
        }
        return self::decode($raw);
    }

    /**
     * @return array<mixed>|null
     */
    public static function decode(string $raw): ?array
    {
        if (strncmp($raw, self::HEADER, strlen(self::HEADER)) === 0) {
            $raw = substr($raw, strlen(self::HEADER));
        }
        if ($raw === '') {
            return null;
        }
        $data = json_decode($raw, true);
        return is_array($data) ? $data : null;
    }

    /**
     * @param array<mixed> $data
     */
    public static function encode(array $data): ?string
    {
        $json = json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR);
        if ($json === false) {
            return null;
        }
        return self::HEADER . $json;
    }

    /**
     * Tulis atomik: file sementara lalu rename. Jatuh ke tulis langsung bila
     * rename tidak diizinkan hosting.
     *
     * @param array<mixed> $data
     */
    public static function write(string $path, array $data): bool
    {
        $payload = self::encode($data);
        if ($payload === null) {
            return false;
        }
        if (!Fs::ensureDir(dirname($path))) {
            return false;
        }
        try {
            $suffix = bin2hex(random_bytes(4));
        } catch (\Exception $e) {
            $suffix = (string) mt_rand();
        }
        $tmp = $path . '.' . $suffix . '.tmp';
        if (@file_put_contents($tmp, $payload, LOCK_EX) === false) {
            return @file_put_contents($path, $payload, LOCK_EX) !== false;
        }
        if (!@rename($tmp, $path)) {
            @unlink($tmp);
            return @file_put_contents($path, $payload, LOCK_EX) !== false;
        }
        return true;
    }
}
