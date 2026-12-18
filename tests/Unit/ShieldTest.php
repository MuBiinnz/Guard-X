<?php

declare(strict_types=1);

namespace GuardGo\Tests\Unit;

use GuardGo\Shield\Bootstrap;
use GuardGo\Shield\Config;
use GuardGo\Shield\Inspector;
use GuardGo\Shield\Outcome;
use GuardGo\Shield\Request;
use GuardGo\Shield\Responder;
use GuardGo\Shield\Result;
use GuardGo\Shield\Shield;
use GuardGo\Store\EventLog;
use GuardGo\Store\FileStore;

final class ShieldTest extends TestCase
{
    private const NOW = 1765900000;

    private string $dir;
    /** @var Responder&object{blocked:list<string>} */
    private Responder $responder;

    protected function setUp(): void
    {
        parent::setUp();
        $this->dir = $this->tempDir();
        $this->responder = new class implements Responder {
            /** @var list<string> */
            public array $blocked = [];

            public function block(string $reference): void
            {
                $this->blocked[] = $reference;
            }
        };
    }

    private function shield(Config $config): Shield
    {
        return Bootstrap::createShield(self::pluginDir(), $this->dir, $config, $this->responder);
    }

    private static function enforce(array $extra = []): Config
    {
        return new Config(array_merge(['mode' => Config::MODE_ENFORCE], $extra));
    }

    private function attack(): Request
    {
        return $this->request(['get' => ['id' => "1' OR '1'='1"]]);
    }

    /**
     * @return list<string>
     */
    private function loggedActions(): array
    {
        return array_column((new EventLog($this->dir))->recent(100, self::NOW), 'action');
    }

    public function testEnforceModeBlocksAttackAndLogs(): void
    {
        $outcome = $this->shield(self::enforce())->run($this->attack(), self::NOW);
        self::assertSame(Outcome::BLOCKED, $outcome->action);
        self::assertSame([$outcome->reference], $this->responder->blocked);
        self::assertMatchesRegularExpression('~^[a-f0-9]{12}$~', $outcome->reference);
        self::assertContains('blocked', $this->loggedActions());
    }

    public function testLearningModeOnlyLogs(): void
    {
        $config = new Config(['mode' => Config::MODE_LEARNING, 'learning_until' => self::NOW + 3600]);
        $outcome = $this->shield($config)->run($this->attack(), self::NOW);
        self::assertSame(Outcome::WOULD_BLOCK, $outcome->action);
        self::assertSame([], $this->responder->blocked);
        self::assertContains('would_block', $this->loggedActions());
    }

    public function testLearningModeEndsAutomatically(): void
    {
        $config = new Config(['mode' => Config::MODE_LEARNING, 'learning_until' => self::NOW - 1]);
        self::assertSame(Config::MODE_ENFORCE, $config->effectiveMode(self::NOW));
        self::assertSame(Outcome::BLOCKED, $this->shield($config)->run($this->attack(), self::NOW)->action);
    }

    public function testOffModeDoesNothing(): void
    {
        $outcome = $this->shield(new Config(['mode' => Config::MODE_OFF]))->run($this->attack(), self::NOW);
        self::assertSame(Outcome::ALLOW, $outcome->action);
        self::assertSame([], $this->loggedActions());
    }

    public function testCleanRequestIsAllowedWithoutLogging(): void
    {
        $outcome = $this->shield(self::enforce())->run($this->request(['get' => ['s' => 'kaos polos']]), self::NOW);
        self::assertSame(Outcome::ALLOW, $outcome->action);
        self::assertSame([], $this->loggedActions());
    }

    public function testSuspiciousLowScoreIsAllowedButLoggedWithCap(): void
    {
        $shield = $this->shield(self::enforce());
        for ($i = 0; $i < 8; $i++) {
            $outcome = $shield->run($this->request(['get' => ['s' => 'cara pakai eval() di php']]), self::NOW);
            self::assertSame(Outcome::ALLOW, $outcome->action);
        }
        self::assertSame(5, count(array_keys($this->loggedActions(), 'suspicious', true)));
    }

    public function testWhitelistedIpBypasses(): void
    {
        $config = self::enforce(['ip_whitelist' => ['198.51.100.0/24']]);
        self::assertSame(Outcome::ALLOW, $this->shield($config)->run($this->attack(), self::NOW)->action);
    }

    public function testHighConfidenceReconBansIp(): void
    {
        $shield = $this->shield(self::enforce());
        $first = $shield->run($this->request(['server' => ['REQUEST_URI' => '/.env']]), self::NOW);
        self::assertSame(Outcome::BLOCKED, $first->action);
        $block = (new FileStore($this->dir))->blocked('198.51.100.20', self::NOW + 10);
        self::assertNotNull($block);
        self::assertSame('recon:recon-sensitive-file', $block['reason']);

        $next = $shield->run($this->request(['get' => ['s' => 'kaos polos']]), self::NOW + 10);
        self::assertSame(Outcome::BLOCKED, $next->action);
        self::assertSame('ip:recon:recon-sensitive-file', $next->reason);
    }

    public function testRepeatedLowConfidenceReconBansAfterThreshold(): void
    {
        $shield = $this->shield(self::enforce());
        $store = new FileStore($this->dir);
        $enum = $this->request(['get' => ['author' => '1']]);
        $shield->run($enum, self::NOW);
        $shield->run($enum, self::NOW + 1);
        self::assertNull($store->blocked('198.51.100.20', self::NOW + 2));
        $shield->run($enum, self::NOW + 2);
        self::assertNotNull($store->blocked('198.51.100.20', self::NOW + 3));
    }

    public function testBlockedIpLoggedOncePerMinute(): void
    {
        (new FileStore($this->dir))->blockIp('198.51.100.20', self::NOW + 3600, 'bruteforce', self::NOW);
        $shield = $this->shield(self::enforce());
        for ($i = 0; $i < 5; $i++) {
            self::assertSame(Outcome::BLOCKED, $shield->run($this->request(), self::NOW + $i)->action);
        }
        self::assertSame(1, count(array_keys($this->loggedActions(), 'ip_blocked', true)));
    }

    public function testAutomaticBlocksIgnoredInLearningButManualBlocksApply(): void
    {
        $store = new FileStore($this->dir);
        $config = new Config(['mode' => Config::MODE_LEARNING, 'learning_until' => self::NOW + 3600]);
        $store->blockIp('198.51.100.20', self::NOW + 3600, 'bruteforce', self::NOW);
        self::assertSame(Outcome::ALLOW, $this->shield($config)->run($this->request(), self::NOW)->action);
        $store->blockIp('198.51.100.21', self::NOW + 3600, 'manual', self::NOW);
        $request = $this->request(['server' => ['REMOTE_ADDR' => '198.51.100.21']]);
        self::assertSame(Outcome::BLOCKED, $this->shield($config)->run($request, self::NOW)->action);
    }

    public function testFailOpenWhenInspectorThrows(): void
    {
        $inspector = new class implements Inspector {
            public function inspect(Request $request): Result
            {
                throw new \RuntimeException('rusak');
            }
        };
        $shield = new Shield(self::enforce(), $inspector, new FileStore($this->dir), new EventLog($this->dir), $this->responder);
        $outcome = $shield->run($this->attack(), self::NOW);
        self::assertSame(Outcome::ALLOW, $outcome->action);
        self::assertSame([], $this->responder->blocked);
        self::assertSame(['error'], $this->loggedActions());
    }

    public function testFailOpenWhenStorageUnavailable(): void
    {
        $shield = Bootstrap::createShield(self::pluginDir(), '/proc/guardgo-tidak-bisa', self::enforce(), $this->responder);
        self::assertSame(Outcome::ALLOW, $shield->run($this->request(['get' => ['s' => 'kaos']]), self::NOW)->action);
        self::assertSame(Outcome::BLOCKED, $shield->run($this->attack(), self::NOW)->action, 'aturan tetap jalan walau penyimpanan gagal');
    }

    public function testBootstrapDataDirResolution(): void
    {
        putenv('GUARDGO_DATA_DIR=/tmp/khusus/');
        self::assertSame('/tmp/khusus', Bootstrap::dataDir('/var/www/wp-content/plugins/guard-go'));
        putenv('GUARDGO_DATA_DIR');
        self::assertSame('/var/www/wp-content/guard-go-data', Bootstrap::dataDir('/var/www/wp-content/plugins/guard-go'));
        self::assertSame([], Bootstrap::cloudflareRanges('/tidak/ada'));
    }

    public function testShieldBootstrapFileIsSafeInCli(): void
    {
        $output = [];
        $code = 0;
        exec(escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg('include ' . var_export(self::pluginDir() . '/shield/bootstrap.php', true) . '; echo defined("GUARDGO_SHIELD_LOADED") ? "ok" : "no";'), $output, $code);
        self::assertSame(0, $code);
        self::assertSame(['ok'], $output);
    }
}
