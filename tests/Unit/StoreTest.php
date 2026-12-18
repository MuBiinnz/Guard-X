<?php

declare(strict_types=1);

namespace GuardGo\Tests\Unit;

use GuardGo\Shield\Config;
use GuardGo\Store\ConfigRepository;
use GuardGo\Store\EventLog;
use GuardGo\Store\FileStore;
use GuardGo\Store\Fs;
use GuardGo\Store\JsonFile;

final class StoreTest extends TestCase
{
    public function testHitCountsWithinSlidingWindow(): void
    {
        $store = new FileStore($this->tempDir());
        self::assertSame(1, $store->hit('k', 60, 1000));
        self::assertSame(2, $store->hit('k', 60, 1010));
        self::assertSame(3, $store->hit('k', 60, 1059));
        // Di detik 1061 kejadian detik 1000 sudah keluar jendela 60 detik.
        self::assertSame(3, $store->hit('k', 60, 1061));
        self::assertSame(3, $store->count('k', 60, 1061));
        self::assertSame(2, $store->count('k', 60, 1110));
        self::assertSame(0, $store->count('lain', 60, 1061));
    }

    public function testHitCapsStoredTimestamps(): void
    {
        $store = new FileStore($this->tempDir());
        $last = 0;
        for ($i = 0; $i < 250; $i++) {
            $last = $store->hit('banyak', 3600, 1000 + $i);
        }
        self::assertSame(200, $last);
    }

    public function testIpFloodCannotExhaustDisk(): void
    {
        $dir = $this->tempDir();
        $store = new FileStore($dir);
        $now = 1765900000;
        for ($i = 0; $i < 6000; $i++) {
            $store->hit('log:suspicious:10.' . intdiv($i, 65536) . '.' . intdiv($i % 65536, 256) . '.' . ($i % 256), 60, $now);
        }
        $files = glob($dir . '/counters/*.php') ?: [];
        self::assertLessThanOrEqual(256, count($files), 'jumlah file dibatasi 256 bucket');
        $total = 0;
        foreach ($files as $file) {
            $data = JsonFile::read($file);
            self::assertIsArray($data);
            self::assertLessThanOrEqual(4000, count($data));
            $total += count($data);
        }
        self::assertSame(6000, $total);
    }

    public function testBucketCapDropsLeastRecentKeys(): void
    {
        $dir = $this->tempDir();
        $store = new FileStore($dir);
        $now = 1765900000;
        // Cari 4001 kunci yang jatuh ke bucket yang sama.
        $keys = [];
        for ($i = 0; count($keys) < 4001; $i++) {
            if (strncmp(sha1('k' . $i), '00', 2) === 0) {
                $keys[] = 'k' . $i;
            }
        }
        foreach ($keys as $offset => $key) {
            $store->hit($key, 86400, $now + $offset);
        }
        $data = JsonFile::read($dir . '/counters/00.php');
        self::assertIsArray($data);
        self::assertCount(4000, $data);
        self::assertSame(0, $store->count($keys[0], 86400, $now + 5000), 'kunci paling lama dibuang');
        self::assertSame(1, $store->count($keys[4000], 86400, $now + 5000));
    }

    public function testLocks(): void
    {
        $store = new FileStore($this->tempDir());
        self::assertSame(0, $store->lockedUntil('akun', 100));
        $store->setLock('akun', 500, 'uji');
        self::assertSame(500, $store->lockedUntil('akun', 100));
        self::assertSame(0, $store->lockedUntil('akun', 500));
        $store->clearLock('akun');
        self::assertSame(0, $store->lockedUntil('akun', 100));
    }

    public function testBlocklistLifecycle(): void
    {
        $store = new FileStore($this->tempDir());
        self::assertNull($store->blocked('1.2.3.4', 100));
        $store->blockIp('1.2.3.4', 1000, 'uji', 100);
        $block = $store->blocked('1.2.3.4', 200);
        self::assertNotNull($block);
        self::assertSame(1000, $block['until']);
        self::assertSame('uji', $block['reason']);
        self::assertNull($store->blocked('1.2.3.4', 1000));
        self::assertArrayHasKey('1.2.3.4', $store->activeBlocks(200));
        $store->unblockIp('1.2.3.4');
        self::assertNull($store->blocked('1.2.3.4', 200));
    }

    public function testBlocklistIsShardedCappedAndPrunesExpired(): void
    {
        $dir = $this->tempDir();
        $store = new FileStore($dir);
        $ips = [];
        for ($i = 0; count($ips) < 206; $i++) {
            $ip = '10.' . intdiv($i, 65536) . '.' . intdiv($i % 65536, 256) . '.' . ($i % 256);
            if (strncmp(sha1($ip), '00', 2) === 0) {
                $ips[] = $ip;
            }
        }
        $store->blockIp($ips[0], 150, 'lama', 100);
        foreach (array_slice($ips, 1) as $offset => $ip) {
            $store->blockIp($ip, 10000 + $offset, 'banjir', 200);
        }
        $list = JsonFile::read($dir . '/blocklist/00.php');
        self::assertIsArray($list);
        self::assertCount(200, $list);
        self::assertArrayNotHasKey($ips[0], $list, 'blokir kedaluwarsa dibuang');
        self::assertArrayNotHasKey($ips[1], $list, 'blokir paling cepat habis dibuang saat penuh');
        self::assertArrayHasKey($ips[205], $list);
        self::assertLessThanOrEqual(256, count(glob($dir . '/blocklist/*.php') ?: []));
    }

    public function testLongerBlockIsNotShortened(): void
    {
        $store = new FileStore($this->tempDir());
        $store->blockIp('5.6.7.8', 5000, 'manual', 100);
        $store->blockIp('5.6.7.8', 1000, 'recon', 100);
        $block = $store->blocked('5.6.7.8', 200);
        self::assertNotNull($block);
        self::assertSame(5000, $block['until']);
        self::assertSame('manual', $block['reason']);
    }

    public function testGcRemovesExpiredEntries(): void
    {
        $dir = $this->tempDir();
        $store = new FileStore($dir);
        $now = time();
        $store->hit('lama', 60, $now - 200000);
        $store->hit('baru', 60, $now - 10);
        $store->setLock('kunci-lama', $now - 5, 'uji');
        $store->blockIp('9.9.9.9', $now - 10, 'uji', $now - 100);
        $store->blockIp('8.8.8.8', $now + 3600, 'uji', $now);
        self::assertSame(3, $store->gc($now), "penghitung lama, kunci lama, dan blokir kedaluwarsa dibuang");
        self::assertSame(1, $store->count('baru', 60, $now));
        self::assertArrayNotHasKey('9.9.9.9', $store->activeBlocks($now));
        self::assertNotNull($store->blocked('8.8.8.8', $now));
    }

    public function testStoreFailsSafelyOnUnwritableDir(): void
    {
        $store = new FileStore('/proc/guardgo-tidak-bisa');
        self::assertSame(0, $store->hit('k', 60, 100));
        self::assertFalse($store->blockIp('1.1.1.1', 200, 'x', 100));
        self::assertNull($store->blocked('1.1.1.1', 100));
    }

    public function testEventLogWritesAndReadsNewestFirst(): void
    {
        $log = new EventLog($this->tempDir());
        $now = 1765900000;
        $log->write(['action' => 'satu'], $now - 86400);
        $log->write(['action' => 'dua'], $now);
        $log->write(['action' => 'tiga', 'raw' => "\xff\xfe"], $now);
        $events = $log->recent(10, $now);
        self::assertSame(['tiga', 'dua', 'satu'], array_column($events, 'action'));
        self::assertSame($now, $events[0]['time']);
        self::assertCount(2, $log->recent(2, $now));
    }

    public function testEventLogFilesStartWithExitHeaderAndRespectSizeCap(): void
    {
        $dir = $this->tempDir();
        $log = new EventLog($dir, 200);
        $now = 1765900000;
        for ($i = 0; $i < 20; $i++) {
            $log->write(['action' => 'x', 'n' => $i], $now);
        }
        $files = glob($dir . '/logs/*.php') ?: [];
        self::assertCount(1, $files);
        $content = (string) file_get_contents($files[0]);
        self::assertStringStartsWith(JsonFile::HEADER, $content);
        self::assertLessThan(400, strlen($content));
    }

    public function testEventLogGc(): void
    {
        $dir = $this->tempDir();
        $log = new EventLog($dir);
        $log->write(['action' => 'lama'], 1000);
        foreach (glob($dir . '/logs/*.php') ?: [] as $file) {
            touch($file, time() - 40 * 86400);
        }
        self::assertSame(1, $log->gc(time()));
        self::assertSame(0, $log->gc(time()));
    }

    public function testJsonFileRoundTripAndCorruption(): void
    {
        $dir = $this->tempDir();
        self::assertTrue(JsonFile::write($dir . '/a/b.php', ['x' => 1]));
        self::assertSame(['x' => 1], JsonFile::read($dir . '/a/b.php'));
        file_put_contents($dir . '/rusak.php', JsonFile::HEADER . '{rusak');
        self::assertNull(JsonFile::read($dir . '/rusak.php'));
        self::assertNull(JsonFile::read($dir . '/tidak-ada.php'));
        self::assertNull(JsonFile::decode(JsonFile::HEADER));
        self::assertSame(['a' => 'b'], JsonFile::decode('{"a":"b"}'));
    }

    public function testConfigRepositoryRoundTrip(): void
    {
        $repo = new ConfigRepository($this->tempDir());
        self::assertFalse($repo->exists());
        self::assertSame(Config::MODE_LEARNING, $repo->load()->string('mode'));
        $repo->save(new Config(['mode' => Config::MODE_ENFORCE, 'bf_ip_max' => 7]));
        $loaded = $repo->load();
        self::assertTrue($repo->exists());
        self::assertSame(Config::MODE_ENFORCE, $loaded->string('mode'));
        self::assertSame(7, $loaded->int('bf_ip_max'));
    }

    public function testProtectedDirAndRemoveTree(): void
    {
        $base = $this->tempDir();
        $dir = $base . '/guard-go-data';
        self::assertTrue(Fs::ensureProtectedDir($dir));
        self::assertFileExists($dir . '/.htaccess');
        self::assertStringContainsString('Require all denied', (string) file_get_contents($dir . '/.htaccess'));
        self::assertFileExists($dir . '/index.php');
        mkdir($dir . '/sub/deep', 0755, true);
        file_put_contents($dir . '/sub/deep/f.txt', 'x');
        self::assertFalse(Fs::removeTree($dir, 'nama-lain'), 'folder dengan nama lain tidak boleh dihapus');
        self::assertDirectoryExists($dir);
        self::assertTrue(Fs::removeTree($dir, 'guard-go-data'));
        self::assertDirectoryDoesNotExist($dir);
        self::assertTrue(Fs::removeTree($dir, 'guard-go-data'));
    }
}
