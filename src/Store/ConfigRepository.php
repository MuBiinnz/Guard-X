<?php

declare(strict_types=1);

namespace GuardGo\Store;

use GuardGo\Shield\Config;

/**
 * Baca dan tulis konfigurasi Shield sebagai JSON (bukan PHP yang di-include),
 * sehingga file konfigurasi tidak pernah dieksekusi.
 */
final class ConfigRepository
{
    private string $path;

    public function __construct(string $dataDir)
    {
        $this->path = rtrim($dataDir, '/\\') . '/config.php';
    }

    public function load(): Config
    {
        $data = JsonFile::read($this->path);
        if (!is_array($data)) {
            return new Config();
        }
        $values = [];
        foreach ($data as $key => $value) {
            if (is_string($key)) {
                $values[$key] = $value;
            }
        }
        return new Config($values);
    }

    public function save(Config $config): bool
    {
        return JsonFile::write($this->path, $config->toArray());
    }

    public function exists(): bool
    {
        return is_file($this->path);
    }

    public function path(): string
    {
        return $this->path;
    }
}
