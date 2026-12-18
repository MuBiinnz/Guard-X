<?php

declare(strict_types=1);

namespace GuardGo\Tests\Unit;

use GuardGo\Shield\BruteForcePolicy;
use GuardGo\Shield\Config;
use GuardGo\Store\EventLog;
use GuardGo\Store\FileStore;

final class BruteForcePolicyTest extends TestCase
{
    private const NOW = 1765900000;

    private function policy(Config $config, string $dir): BruteForcePolicy
    {
        return new BruteForcePolicy($config, new FileStore($dir), new EventLog($dir));
    }

    public function testFifthFailureFromOneIpBlocksForOneHour(): void
    {
        $dir = $this->tempDir();
        $policy = $this->policy(new Config(['mode' => Config::MODE_ENFORCE]), $dir);
        for ($i = 0; $i < 4; $i++) {
            self::assertFalse($policy->recordFailure('203.0.113.5', 'admin', self::NOW + $i)['ip_blocked']);
        }
        $outcome = $policy->recordFailure('203.0.113.5', 'admin', self::NOW + 4);
        self::assertTrue($outcome['ip_blocked']);
        self::assertSame(5, $outcome['ip_failures']);
        $block = (new FileStore($dir))->blocked('203.0.113.5', self::NOW + 10);
        self::assertNotNull($block);
        self::assertSame(self::NOW + 4 + 3600, $block['until']);
        self::assertSame('bruteforce', $block['reason']);
    }

    public function testFailuresOutsideWindowDoNotAccumulate(): void
    {
        $policy = $this->policy(new Config(['mode' => Config::MODE_ENFORCE]), $this->tempDir());
        for ($i = 0; $i < 10; $i++) {
            self::assertFalse($policy->recordFailure('203.0.113.6', 'admin', self::NOW + $i * 100)['ip_blocked']);
        }
    }

    public function testDistributedAttackLocksAccount(): void
    {
        $dir = $this->tempDir();
        $policy = $this->policy(new Config(['mode' => Config::MODE_ENFORCE]), $dir);
        for ($i = 0; $i < 19; $i++) {
            $policy->recordFailure('203.0.113.' . $i, 'Admin', self::NOW);
        }
        self::assertSame(0, $policy->accountLockedUntil('admin', self::NOW));
        $outcome = $policy->recordFailure('203.0.113.99', ' ADMIN ', self::NOW);
        self::assertTrue($outcome['account_locked']);
        self::assertSame(self::NOW + 1800, $policy->accountLockedUntil('admin', self::NOW + 1));
        self::assertSame(0, $policy->accountLockedUntil('admin', self::NOW + 1800));
        self::assertSame(0, $policy->accountLockedUntil('budi', self::NOW + 1));
    }

    public function testLearningModeOnlyLogs(): void
    {
        $dir = $this->tempDir();
        $config = new Config(['mode' => Config::MODE_LEARNING, 'learning_until' => self::NOW + 3600]);
        $policy = $this->policy($config, $dir);
        for ($i = 0; $i < 25; $i++) {
            $outcome = $policy->recordFailure('203.0.113.7', 'admin', self::NOW);
            self::assertFalse($outcome['ip_blocked']);
            self::assertFalse($outcome['account_locked']);
        }
        self::assertNull((new FileStore($dir))->blocked('203.0.113.7', self::NOW));
        self::assertSame(0, $policy->accountLockedUntil('admin', self::NOW));
        $actions = array_column((new EventLog($dir))->recent(100, self::NOW), 'action');
        self::assertContains('would_block', $actions);
        self::assertContains('would_lock_account', $actions);
    }

    public function testWhitelistAndOffModeSkipEverything(): void
    {
        $whitelisted = $this->policy(new Config(['mode' => Config::MODE_ENFORCE, 'ip_whitelist' => ['203.0.113.0/24']]), $this->tempDir());
        $off = $this->policy(new Config(['mode' => Config::MODE_OFF]), $this->tempDir());
        for ($i = 0; $i < 10; $i++) {
            self::assertSame(0, $whitelisted->recordFailure('203.0.113.8', 'admin', self::NOW)['ip_failures']);
            self::assertSame(0, $off->recordFailure('203.0.113.8', 'admin', self::NOW)['ip_failures']);
        }
    }

    public function testEmptyUsernameCountsOnlyIp(): void
    {
        $outcome = $this->policy(new Config(['mode' => Config::MODE_ENFORCE]), $this->tempDir())->recordFailure('203.0.113.9', '', self::NOW);
        self::assertSame(1, $outcome['ip_failures']);
        self::assertSame(0, $outcome['account_failures']);
    }

    public function testAccountLogDoesNotStorePlainUsername(): void
    {
        $dir = $this->tempDir();
        $policy = $this->policy(new Config(['mode' => Config::MODE_ENFORCE]), $dir);
        for ($i = 0; $i < 20; $i++) {
            $policy->recordFailure('203.0.113.' . $i, 'rahasia-admin', self::NOW);
        }
        foreach (glob($dir . '/logs/*.php') ?: [] as $file) {
            self::assertStringNotContainsString('rahasia-admin', (string) file_get_contents($file));
        }
    }
}
