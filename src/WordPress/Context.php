<?php

declare(strict_types=1);

namespace GuardGo\WordPress;

use GuardGo\Shield\Bootstrap;
use GuardGo\Shield\BruteForcePolicy;
use GuardGo\Shield\Config;
use GuardGo\Shield\IpResolver;
use GuardGo\Store\ConfigRepository;
use GuardGo\Store\EventLog;
use GuardGo\Store\FileStore;

/**
 * Wadah dependensi Guard Go di sisi WordPress.
 */
final class Context
{
    public string $pluginFile;
    public string $pluginDir;
    public string $dataDir;
    public ConfigRepository $configRepository;
    public FileStore $store;
    public EventLog $log;

    private ?Config $config = null;

    public function __construct(string $pluginFile)
    {
        $this->pluginFile = $pluginFile;
        $this->pluginDir = dirname($pluginFile);
        $this->dataDir = Bootstrap::dataDir($this->pluginDir);
        $this->configRepository = new ConfigRepository($this->dataDir);
        $this->store = new FileStore($this->dataDir);
        $this->log = new EventLog($this->dataDir);
    }

    public function config(): Config
    {
        if ($this->config === null) {
            $this->config = $this->configRepository->load();
        }
        return $this->config;
    }

    public function saveConfig(Config $config): bool
    {
        $this->config = $config;
        return $this->configRepository->save($config);
    }

    public function installer(): Installer
    {
        $muDir = defined('WPMU_PLUGIN_DIR') ? (string) constant('WPMU_PLUGIN_DIR') : dirname($this->pluginDir, 2) . '/mu-plugins';
        $siteRoot = defined('ABSPATH') ? (string) constant('ABSPATH') : dirname($this->pluginDir, 3);
        return new Installer($siteRoot, $muDir, $this->pluginDir . '/shield/bootstrap.php', $this->dataDir);
    }

    public function ipResolver(): IpResolver
    {
        return new IpResolver(Bootstrap::cloudflareRanges($this->pluginDir), $this->config()->bool('trust_cloudflare'));
    }

    public function bruteForce(): BruteForcePolicy
    {
        return new BruteForcePolicy($this->config(), $this->store, $this->log);
    }

    public function clientIp(): string
    {
        return $this->ipResolver()->resolve($_SERVER);
    }
}
