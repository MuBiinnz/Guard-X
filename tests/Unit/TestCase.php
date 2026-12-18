<?php

declare(strict_types=1);

namespace GuardGo\Tests\Unit;

use GuardGo\Shield\Bootstrap;
use GuardGo\Shield\Config;
use GuardGo\Shield\Engine;
use GuardGo\Shield\IpResolver;
use GuardGo\Shield\Normalizer;
use GuardGo\Shield\Request;
use GuardGo\Shield\RuleSet;
use GuardGo\Store\Fs;
use PHPUnit\Framework\TestCase as BaseTestCase;

abstract class TestCase extends BaseTestCase
{
    /** @var list<string> */
    private array $tempDirs = [];

    protected function tearDown(): void
    {
        foreach ($this->tempDirs as $dir) {
            Fs::removeTree($dir, basename($dir));
        }
        $this->tempDirs = [];
        parent::tearDown();
    }

    protected function tempDir(): string
    {
        $dir = sys_get_temp_dir() . '/guardgo-test-' . bin2hex(random_bytes(6));
        mkdir($dir, 0755, true);
        $real = realpath($dir);
        $this->tempDirs[] = $real === false ? $dir : $real;
        return $real === false ? $dir : $real;
    }

    protected static function pluginDir(): string
    {
        return dirname(__DIR__, 2);
    }

    protected function engine(?Config $config = null): Engine
    {
        $config = $config ?? new Config();
        $rules = RuleSet::fromFile(self::pluginDir() . '/rules/base-rules.php', $config->stringList('disabled_rules'));
        return new Engine($rules, new Normalizer($config->int('max_value_bytes')), $config->int('block_threshold'));
    }

    /**
     * @param array<string,mixed> $overrides keys: server,get,post,cookies,files,raw
     */
    protected function request(array $overrides = [], ?Config $config = null): Request
    {
        $server = array_replace(
            [
                'REQUEST_METHOD' => 'GET',
                'REQUEST_URI' => '/',
                'REMOTE_ADDR' => '198.51.100.20',
                'HTTP_USER_AGENT' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36',
            ],
            self::arrayOf($overrides['server'] ?? [])
        );
        $raw = $overrides['raw'] ?? null;
        return Request::fromArrays(
            $config ?? new Config(),
            new IpResolver(Bootstrap::cloudflareRanges(self::pluginDir())),
            $server,
            self::arrayOf($overrides['get'] ?? []),
            self::arrayOf($overrides['post'] ?? []),
            self::arrayOf($overrides['cookies'] ?? []),
            self::arrayOf($overrides['files'] ?? []),
            is_string($raw) ? $raw : null
        );
    }

    /**
     * @param mixed $value
     * @return array<mixed>
     */
    private static function arrayOf($value): array
    {
        return is_array($value) ? $value : [];
    }
}
