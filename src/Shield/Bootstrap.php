<?php

declare(strict_types=1);

namespace GuardGo\Shield;

use GuardGo\Store\ConfigRepository;
use GuardGo\Store\EventLog;
use GuardGo\Store\FileStore;

/**
 * Merakit Shield dari lingkungan PHP saat request berjalan.
 */
final class Bootstrap
{
    public static function dataDir(string $pluginDir): string
    {
        $env = getenv('GUARDGO_DATA_DIR');
        if (is_string($env) && $env !== '') {
            return rtrim($env, '/\\');
        }
        if (defined('GUARDGO_DATA_DIR')) {
            $constant = constant('GUARDGO_DATA_DIR');
            if (is_string($constant) && $constant !== '') {
                return rtrim($constant, '/\\');
            }
        }
        // wp-content/plugins/guard-go -> wp-content/guard-go-data
        return dirname($pluginDir, 2) . '/guard-go-data';
    }

    /**
     * @return list<string>
     */
    public static function cloudflareRanges(string $pluginDir): array
    {
        $file = $pluginDir . '/data/cloudflare-ips.php';
        if (!is_file($file)) {
            return [];
        }
        $ranges = include $file;
        $out = [];
        if (is_array($ranges)) {
            foreach ($ranges as $range) {
                if (is_string($range)) {
                    $out[] = $range;
                }
            }
        }
        return $out;
    }

    public static function createShield(string $pluginDir, string $dataDir, ?Config $config = null, ?Responder $responder = null): Shield
    {
        $config = $config ?? (new ConfigRepository($dataDir))->load();
        $rules = RuleSet::fromFile($pluginDir . '/rules/base-rules.php', $config->stringList('disabled_rules'));
        $engine = new Engine($rules, new Normalizer($config->int('max_value_bytes')), $config->int('block_threshold'));
        return new Shield($config, $engine, new FileStore($dataDir), new EventLog($dataDir), $responder ?? new HttpResponder());
    }

    /**
     * Titik masuk dari shield/bootstrap.php.
     */
    public static function run(string $pluginDir): void
    {
        $dataDir = self::dataDir($pluginDir);
        $config = (new ConfigRepository($dataDir))->load();
        if ($config->effectiveMode(time()) === Config::MODE_OFF) {
            return;
        }
        $resolver = new IpResolver(self::cloudflareRanges($pluginDir), $config->bool('trust_cloudflare'));
        $request = Request::fromArrays(
            $config,
            $resolver,
            $_SERVER,
            $_GET,
            $_POST,
            $_COOKIE,
            $_FILES,
            Request::readJsonBody($_SERVER, $config->int('max_body_bytes'))
        );
        self::createShield($pluginDir, $dataDir, $config)->run($request, time());
    }
}
