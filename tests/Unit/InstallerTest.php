<?php

declare(strict_types=1);

namespace GuardGo\Tests\Unit;

use GuardGo\Shield\Config;
use GuardGo\Store\ConfigRepository;
use GuardGo\WordPress\Installer;

final class InstallerTest extends TestCase
{
    private const NOW = 1765900000;

    private string $root;
    private Installer $installer;

    protected function setUp(): void
    {
        parent::setUp();
        $this->root = $this->tempDir();
        mkdir($this->root . '/wp-content/plugins/guard-go/shield', 0755, true);
        file_put_contents($this->root . '/wp-content/plugins/guard-go/shield/bootstrap.php', "<?php\n");
        $this->installer = new Installer(
            $this->root,
            $this->root . '/wp-content/mu-plugins',
            $this->root . '/wp-content/plugins/guard-go/shield/bootstrap.php',
            $this->root . '/wp-content/guard-go-data'
        );
    }

    public function testFreshInstallCreatesAllLoaders(): void
    {
        $result = $this->installer->install(self::NOW);
        self::assertSame(Installer::PREPEND_INSTALLED, $result['prepend']);
        self::assertTrue($result['mu_plugin']);
        self::assertTrue($result['data_dir']);
        self::assertSame([], $result['notes']);

        $ini = (string) file_get_contents($this->root . '/.user.ini');
        self::assertStringContainsString(Installer::BEGIN_MARKER, $ini);
        self::assertStringContainsString('auto_prepend_file = "' . $this->installer->loaderPath() . '"', $ini);
        self::assertFileExists($this->installer->muPluginPath());
        self::assertFileExists($this->installer->loaderPath());
        self::assertFileExists($this->root . '/wp-content/guard-go-data/.htaccess');

        $config = (new ConfigRepository($this->root . '/wp-content/guard-go-data'))->load();
        self::assertSame(Config::MODE_LEARNING, $config->string('mode'));
        self::assertSame(self::NOW + 7 * 86400, $config->int('learning_until'));
        self::assertSame(Installer::PREPEND_INSTALLED, $this->installer->prependStatus());
    }

    public function testInstallIsIdempotentAndKeepsConfig(): void
    {
        $this->installer->install(self::NOW);
        $repo = new ConfigRepository($this->root . '/wp-content/guard-go-data');
        $repo->save($repo->load()->with(['mode' => Config::MODE_ENFORCE]));
        $this->installer->install(self::NOW + 100);
        $this->installer->install(self::NOW + 200);
        $ini = (string) file_get_contents($this->root . '/.user.ini');
        self::assertSame(1, substr_count($ini, Installer::BEGIN_MARKER));
        self::assertSame(Config::MODE_ENFORCE, $repo->load()->string('mode'));
    }

    public function testUninstallRestoresExistingUserIniByteForByte(): void
    {
        $original = "; pengaturan hosting\nmemory_limit = 256M\nupload_max_filesize = 64M\n";
        file_put_contents($this->root . '/.user.ini', $original);
        $this->installer->install(self::NOW);
        self::assertStringContainsString('memory_limit = 256M', (string) file_get_contents($this->root . '/.user.ini'));

        $result = $this->installer->uninstall();
        self::assertTrue($result['user_ini_clean']);
        self::assertTrue($result['mu_plugin_removed']);
        self::assertSame($original, file_get_contents($this->root . '/.user.ini'));
        self::assertFileDoesNotExist($this->installer->muPluginPath());
        self::assertFileDoesNotExist($this->installer->loaderPath());
        self::assertDirectoryExists($this->root . '/wp-content/guard-go-data', 'data tetap disimpan saat nonaktif');
    }

    public function testUninstallDeletesUserIniCreatedByGuardGo(): void
    {
        $this->installer->install(self::NOW);
        $this->installer->uninstall();
        self::assertFileDoesNotExist($this->root . '/.user.ini');
        self::assertSame(Installer::PREPEND_ABSENT, $this->installer->prependStatus());
    }

    public function testUninstallKeepsLinesAddedAfterInstall(): void
    {
        $this->installer->install(self::NOW);
        file_put_contents($this->root . '/.user.ini', "max_execution_time = 60\n", FILE_APPEND);
        $this->installer->uninstall();
        $ini = (string) file_get_contents($this->root . '/.user.ini');
        self::assertStringContainsString('max_execution_time = 60', $ini);
        self::assertStringNotContainsString('Guard Go', $ini);
    }

    public function testForeignPrependIsNeverOverwritten(): void
    {
        $original = "auto_prepend_file = '/home/u/public_html/wordfence-waf.php'\n";
        file_put_contents($this->root . '/.user.ini', $original);
        $result = $this->installer->install(self::NOW);
        self::assertSame(Installer::PREPEND_CONFLICT, $result['prepend']);
        self::assertTrue($result['mu_plugin'], 'mode cadangan tetap terpasang');
        self::assertSame($original, file_get_contents($this->root . '/.user.ini'));
        self::assertSame(Installer::PREPEND_CONFLICT, $this->installer->prependStatus());
        $this->installer->uninstall();
        self::assertSame($original, file_get_contents($this->root . '/.user.ini'));
    }

    public function testCommentedPrependIsNotAConflict(): void
    {
        file_put_contents($this->root . '/.user.ini', "; auto_prepend_file = /lama.php\n");
        self::assertSame(Installer::PREPEND_INSTALLED, $this->installer->install(self::NOW)['prepend']);
    }

    public function testForeignMuPluginWithSameNameIsNotDeleted(): void
    {
        mkdir($this->root . '/wp-content/mu-plugins', 0755, true);
        $path = $this->root . '/wp-content/mu-plugins/' . Installer::MU_FILENAME;
        file_put_contents($path, "<?php // milik orang lain\n");
        self::assertFalse($this->installer->uninstall()['mu_plugin_removed']);
        self::assertFileExists($path);
    }

    public function testLoaderStubSurvivesMissingPlugin(): void
    {
        $this->installer->install(self::NOW);
        unlink($this->root . '/wp-content/plugins/guard-go/shield/bootstrap.php');
        $output = [];
        $code = 0;
        exec(escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg('include ' . var_export($this->installer->loaderPath(), true) . '; echo "situs-tetap-jalan";'), $output, $code);
        self::assertSame(0, $code);
        self::assertSame(['situs-tetap-jalan'], $output);
    }

    public function testMuPluginAndLoaderAreValidPhp(): void
    {
        $this->installer->install(self::NOW);
        foreach ([$this->installer->muPluginPath(), $this->installer->loaderPath()] as $file) {
            $output = [];
            $code = 0;
            exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($file), $output, $code);
            self::assertSame(0, $code, implode("\n", $output));
            self::assertStringContainsString(Installer::SIGNATURE, (string) file_get_contents($file));
        }
    }

    public function testUnwritableRootFallsBackToMuPlugin(): void
    {
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            self::markTestSkipped('root mengabaikan izin file.');
        }
        chmod($this->root, 0555);
        try {
            $result = $this->installer->install(self::NOW);
        } finally {
            chmod($this->root, 0755);
        }
        self::assertNotSame(Installer::PREPEND_INSTALLED, $result['prepend']);
    }

    public function testStripBlockHelpers(): void
    {
        $content = "a = 1\n\n" . Installer::BEGIN_MARKER . "\nauto_prepend_file = \"/x\"\n" . Installer::END_MARKER . "\n";
        self::assertSame("a = 1\n", Installer::stripBlock($content));
        self::assertSame('', Installer::stripBlock(Installer::BEGIN_MARKER . "\nx\n" . Installer::END_MARKER . "\n"));
        self::assertTrue(Installer::hasForeignPrepend("  AUTO_PREPEND_FILE=/a.php"));
        self::assertFalse(Installer::hasForeignPrepend("; auto_prepend_file=/a.php"));
        self::assertFalse(Installer::hasForeignPrepend("auto_prepend_file ="));
    }
}
