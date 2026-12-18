<?php

declare(strict_types=1);

namespace GuardGo\Store;

/**
 * Log kejadian lokal (JSON per baris) dengan batas ukuran harian dan retensi.
 * Fase berikutnya: agent mengirim log ini ke server pusat.
 */
final class EventLog
{
    private string $dir;
    private int $maxBytesPerDay;

    public function __construct(string $dataDir, int $maxBytesPerDay = 5242880)
    {
        $this->dir = rtrim($dataDir, '/\\') . '/logs';
        $this->maxBytesPerDay = $maxBytesPerDay;
    }

    /**
     * @param array<string,mixed> $event
     */
    public function write(array $event, int $now): bool
    {
        if (!Fs::ensureDir($this->dir)) {
            return false;
        }
        $file = $this->fileFor($now);
        clearstatcache(true, $file);
        if (is_file($file) && (int) filesize($file) >= $this->maxBytesPerDay) {
            return false;
        }
        $event['time'] = $now;
        $line = json_encode($event, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR);
        if ($line === false) {
            return false;
        }
        if (!is_file($file)) {
            @file_put_contents($file, JsonFile::HEADER, LOCK_EX);
        }
        return @file_put_contents($file, $line . "\n", FILE_APPEND | LOCK_EX) !== false;
    }

    /**
     * @return list<array<string,mixed>>
     */
    public function recent(int $limit, int $now): array
    {
        $events = [];
        foreach ([$now, $now - 86400] as $day) {
            $file = $this->fileFor($day);
            if (!is_file($file)) {
                continue;
            }
            $lines = @file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            if ($lines === false) {
                continue;
            }
            for ($i = count($lines) - 1; $i >= 0 && count($events) < $limit; $i--) {
                $decoded = json_decode($lines[$i], true);
                if (is_array($decoded)) {
                    /** @var array<string,mixed> $decoded */
                    $events[] = $decoded;
                }
            }
            if (count($events) >= $limit) {
                break;
            }
        }
        return $events;
    }

    public function gc(int $now, int $days = 14): int
    {
        if (!is_dir($this->dir)) {
            return 0;
        }
        $removed = 0;
        $files = glob($this->dir . '/events-*.php');
        if ($files === false) {
            return 0;
        }
        foreach ($files as $file) {
            if ((int) filemtime($file) < $now - $days * 86400 && @unlink($file)) {
                $removed++;
            }
        }
        return $removed;
    }

    private function fileFor(int $time): string
    {
        return $this->dir . '/events-' . gmdate('Ymd', $time) . '.php';
    }
}
