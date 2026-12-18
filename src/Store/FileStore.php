<?php

declare(strict_types=1);

namespace GuardGo\Store;

/**
 * Penyimpanan berbasis file untuk penghitung (rate limit), kunci akun, dan
 * daftar blokir IP. Dirancang untuk shared hosting tanpa Redis/APCu.
 *
 * Semua data dipecah ke paling banyak 256 file per jenis berdasarkan hash
 * kunci, dengan batas jumlah entri per file. Banjir jutaan IP tidak bisa
 * memenuhi disk, dan setiap request hanya membaca satu file kecil.
 */
final class FileStore
{
    private const MAX_TIMESTAMPS = 200;
    private const MAX_WINDOW = 86400;
    private const MAX_KEYS_PER_BUCKET = 4000;
    private const MAX_BLOCKS_PER_BUCKET = 200;

    private const COUNTERS = 'counters';
    private const LOCKS = 'locks';
    private const BLOCKLIST = 'blocklist';

    private string $dir;

    public function __construct(string $dataDir)
    {
        $this->dir = rtrim($dataDir, '/\\');
    }

    /**
     * Catat satu kejadian dan kembalikan jumlah kejadian dalam jendela waktu.
     */
    public function hit(string $key, int $window, int $now): int
    {
        $id = sha1($key);
        $count = 0;
        $this->mutate(
            self::COUNTERS,
            $id,
            static function (array $entries) use ($id, $window, $now, &$count): array {
                $times = [];
                $existing = $entries[$id] ?? null;
                if (is_array($existing)) {
                    foreach ($existing as $time) {
                        if (is_int($time) && $time > $now - $window) {
                            $times[] = $time;
                        }
                    }
                }
                $times[] = $now;
                if (count($times) > self::MAX_TIMESTAMPS) {
                    $times = array_slice($times, -self::MAX_TIMESTAMPS);
                }
                $count = count($times);
                $entries[$id] = $times;
                return self::pruneCounters($entries, $now);
            }
        );
        return $count;
    }

    public function count(string $key, int $window, int $now): int
    {
        $id = sha1($key);
        $times = $this->read(self::COUNTERS, $id)[$id] ?? null;
        if (!is_array($times)) {
            return 0;
        }
        $count = 0;
        foreach ($times as $time) {
            if (is_int($time) && $time > $now - $window) {
                $count++;
            }
        }
        return $count;
    }

    public function setLock(string $key, int $until, string $reason): bool
    {
        $id = sha1($key);
        return $this->mutate(
            self::LOCKS,
            $id,
            static function (array $entries) use ($id, $until, $reason): array {
                $entries[$id] = ['until' => $until, 'reason' => $reason];
                return $entries;
            }
        );
    }

    public function lockedUntil(string $key, int $now): int
    {
        $id = sha1($key);
        $entry = $this->read(self::LOCKS, $id)[$id] ?? null;
        if (!is_array($entry) || !isset($entry['until']) || !is_int($entry['until'])) {
            return 0;
        }
        return $entry['until'] > $now ? $entry['until'] : 0;
    }

    public function clearLock(string $key): void
    {
        $id = sha1($key);
        $this->mutate(
            self::LOCKS,
            $id,
            static function (array $entries) use ($id): array {
                unset($entries[$id]);
                return $entries;
            }
        );
    }

    public function blockIp(string $ip, int $until, string $reason, int $now): bool
    {
        return $this->mutate(
            self::BLOCKLIST,
            sha1($ip),
            static function (array $list) use ($ip, $until, $reason, $now): array {
                $current = $list[$ip] ?? null;
                if (is_array($current) && isset($current['until']) && is_int($current['until']) && $current['until'] > $until) {
                    return $list;
                }
                $list[$ip] = ['until' => $until, 'reason' => $reason, 'at' => $now];
                return self::pruneBlocks($list, $now);
            }
        );
    }

    public function unblockIp(string $ip): bool
    {
        return $this->mutate(
            self::BLOCKLIST,
            sha1($ip),
            static function (array $list) use ($ip): array {
                unset($list[$ip]);
                return $list;
            }
        );
    }

    /**
     * @return array{until:int,reason:string,at:int}|null
     */
    public function blocked(string $ip, int $now): ?array
    {
        return self::activeEntry($this->read(self::BLOCKLIST, sha1($ip))[$ip] ?? null, $now);
    }

    /**
     * @return array<string,array{until:int,reason:string,at:int}>
     */
    public function activeBlocks(int $now): array
    {
        $out = [];
        foreach ($this->files(self::BLOCKLIST) as $file) {
            $data = JsonFile::read($file);
            if (!is_array($data)) {
                continue;
            }
            foreach ($data as $ip => $entry) {
                $active = self::activeEntry($entry, $now);
                if ($active !== null) {
                    $out[(string) $ip] = $active;
                }
            }
        }
        return $out;
    }

    /**
     * Buang penghitung, kunci, dan blokir yang sudah kedaluwarsa.
     * Mengembalikan jumlah entri yang dibuang.
     */
    public function gc(int $now): int
    {
        $removed = 0;
        $pruners = [
            self::COUNTERS => static function (array $entries) use ($now): array {
                return self::pruneCounters($entries, $now);
            },
            self::LOCKS => static function (array $entries) use ($now): array {
                return self::pruneExpired($entries, $now);
            },
            self::BLOCKLIST => static function (array $entries) use ($now): array {
                return self::pruneExpired($entries, $now);
            },
        ];
        foreach ($pruners as $kind => $pruner) {
            foreach ($this->files($kind) as $file) {
                $this->mutateFile(
                    $file,
                    static function (array $entries) use ($pruner, &$removed): array {
                        $before = count($entries);
                        $entries = $pruner($entries);
                        $removed += $before - count($entries);
                        return $entries;
                    }
                );
            }
        }
        return $removed;
    }

    /**
     * @param mixed $entry
     * @return array{until:int,reason:string,at:int}|null
     */
    private static function activeEntry($entry, int $now): ?array
    {
        if (!is_array($entry)) {
            return null;
        }
        $until = isset($entry['until']) && is_int($entry['until']) ? $entry['until'] : 0;
        if ($until <= $now) {
            return null;
        }
        return [
            'until' => $until,
            'reason' => isset($entry['reason']) && is_string($entry['reason']) ? $entry['reason'] : '',
            'at' => isset($entry['at']) && is_int($entry['at']) ? $entry['at'] : 0,
        ];
    }

    /**
     * Buang penghitung yang kejadian terakhirnya lebih dari sehari lalu, lalu
     * batasi jumlah kunci per file dengan membuang yang paling lama tidak aktif.
     *
     * @param array<mixed> $entries
     * @return array<mixed>
     */
    private static function pruneCounters(array $entries, int $now): array
    {
        $lastSeen = [];
        foreach ($entries as $id => $times) {
            $last = is_array($times) && $times !== [] ? end($times) : null;
            if (!is_int($last) || $last <= $now - self::MAX_WINDOW) {
                unset($entries[$id]);
                continue;
            }
            $lastSeen[$id] = $last;
        }
        return self::capByScore($entries, $lastSeen, self::MAX_KEYS_PER_BUCKET);
    }

    /**
     * Buang blokir kedaluwarsa; bila file penuh, blokir yang paling cepat
     * habis dibuang lebih dulu.
     *
     * @param array<mixed> $list
     * @return array<mixed>
     */
    private static function pruneBlocks(array $list, int $now): array
    {
        $list = self::pruneExpired($list, $now);
        $untils = [];
        foreach ($list as $ip => $entry) {
            $untils[$ip] = is_array($entry) && isset($entry['until']) && is_int($entry['until']) ? $entry['until'] : 0;
        }
        return self::capByScore($list, $untils, self::MAX_BLOCKS_PER_BUCKET);
    }

    /**
     * @param array<mixed> $entries
     * @return array<mixed>
     */
    private static function pruneExpired(array $entries, int $now): array
    {
        foreach ($entries as $id => $entry) {
            if (!is_array($entry) || !isset($entry['until']) || !is_int($entry['until']) || $entry['until'] <= $now) {
                unset($entries[$id]);
            }
        }
        return $entries;
    }

    /**
     * @param array<mixed> $entries
     * @param array<array-key,int> $scores entri dengan skor terkecil dibuang lebih dulu
     * @return array<mixed>
     */
    private static function capByScore(array $entries, array $scores, int $max): array
    {
        if (count($entries) <= $max) {
            return $entries;
        }
        asort($scores);
        foreach (array_slice(array_keys($scores), 0, count($entries) - $max) as $id) {
            unset($entries[$id]);
        }
        return $entries;
    }

    /**
     * @return array<mixed>
     */
    private function read(string $kind, string $hash): array
    {
        $data = JsonFile::read($this->path($kind, $hash));
        return is_array($data) ? $data : [];
    }

    /**
     * @param callable(array<mixed>):array<mixed> $mutator
     */
    private function mutate(string $kind, string $hash, callable $mutator): bool
    {
        return $this->mutateFile($this->path($kind, $hash), $mutator);
    }

    /**
     * Baca-ubah-tulis satu file di bawah kunci eksklusif.
     *
     * @param callable(array<mixed>):array<mixed> $mutator
     */
    private function mutateFile(string $path, callable $mutator): bool
    {
        if (!Fs::ensureDir(dirname($path))) {
            return false;
        }
        $handle = @fopen($path, 'c+');
        if ($handle === false) {
            return false;
        }
        try {
            if (!flock($handle, LOCK_EX)) {
                return false;
            }
            $raw = stream_get_contents($handle);
            $data = is_string($raw) ? JsonFile::decode($raw) : null;
            $payload = JsonFile::encode($mutator(is_array($data) ? $data : []));
            $ok = false;
            if ($payload !== null) {
                $ok = ftruncate($handle, 0) && rewind($handle) && fwrite($handle, $payload) !== false;
                fflush($handle);
            }
            flock($handle, LOCK_UN);
            return $ok;
        } finally {
            fclose($handle);
        }
    }

    /**
     * @return list<string>
     */
    private function files(string $kind): array
    {
        $files = glob($this->dir . '/' . $kind . '/*.php');
        return $files === false ? [] : $files;
    }

    private function path(string $kind, string $hash): string
    {
        return $this->dir . '/' . $kind . '/' . substr($hash, 0, 2) . '.php';
    }
}
