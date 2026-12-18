<?php

declare(strict_types=1);

namespace GuardGo\WordPress;

use GuardGo\Shield\Config;
use GuardGo\Store\ConfigRepository;
use GuardGo\Store\Fs;
use GuardGo\Store\JsonFile;

/**
 * Memasang dan mencopot pemuat Shield dengan aman.
 *
 * Prinsip:
 * - .user.ini hanya diubah di dalam blok bertanda milik Guard Go.
 * - Bila sudah ada auto_prepend_file milik pihak lain, Guard Go tidak
 *   menimpanya dan memakai mode cadangan (must-use plugin).
 * - auto_prepend_file menunjuk ke stub di folder data yang mengecek
 *   keberadaan plugin, sehingga situs tidak error walau folder plugin
 *   terhapus tanpa dinonaktifkan.
 * - Pencopotan hanya menghapus blok Guard Go; baris lain tidak disentuh.
 */
final class Installer
{
    public const BEGIN_MARKER = '; BEGIN Guard Go Shield';
    public const END_MARKER = '; END Guard Go Shield';
    public const MU_FILENAME = 'guard-go-shield-loader.php';
    public const LOADER_FILENAME = 'shield-loader.php';
    public const SIGNATURE = 'Guard Go Shield loader';

    public const PREPEND_INSTALLED = 'installed';
    public const PREPEND_CONFLICT = 'conflict';
    public const PREPEND_ABSENT = 'absent';
    public const PREPEND_UNWRITABLE = 'unwritable';

    private string $siteRoot;
    private string $muDir;
    private string $bootstrapFile;
    private string $dataDir;

    public function __construct(string $siteRoot, string $muDir, string $bootstrapFile, string $dataDir)
    {
        $this->siteRoot = rtrim($siteRoot, '/\\');
        $this->muDir = rtrim($muDir, '/\\');
        $this->bootstrapFile = $bootstrapFile;
        $this->dataDir = rtrim($dataDir, '/\\');
    }

    /**
     * @return array{prepend:string,mu_plugin:bool,data_dir:bool,notes:list<string>}
     */
    public function install(int $now): array
    {
        $notes = [];
        $dataOk = Fs::ensureProtectedDir($this->dataDir);
        if (!$dataOk) {
            $notes[] = 'Folder data tidak bisa dibuat: ' . $this->dataDir;
        }

        $repository = new ConfigRepository($this->dataDir);
        if ($dataOk && !$repository->exists()) {
            $repository->save(
                new Config(
                    [
                        'mode' => Config::MODE_LEARNING,
                        'learning_until' => $now + Config::LEARNING_DAYS * 86400,
                        'installed_at' => $now,
                    ]
                )
            );
        }

        $loaderOk = $dataOk && $this->writeLoaderStub();
        $muOk = $this->writeMuPlugin();
        if (!$muOk) {
            $notes[] = 'Must-use plugin tidak bisa ditulis di ' . $this->muDir;
        }

        $prepend = self::PREPEND_UNWRITABLE;
        if ($loaderOk) {
            $prepend = $this->installUserIni($now);
        }
        if ($prepend === self::PREPEND_CONFLICT) {
            $notes[] = 'auto_prepend_file sudah dipakai plugin lain; Shield memakai mode cadangan (must-use plugin).';
        } elseif ($prepend === self::PREPEND_UNWRITABLE) {
            $notes[] = '.user.ini tidak bisa ditulis; Shield memakai mode cadangan (must-use plugin).';
        }

        return ['prepend' => $prepend, 'mu_plugin' => $muOk, 'data_dir' => $dataOk, 'notes' => $notes];
    }

    /**
     * Cabut semua pemuat Shield. Data dan log tidak dihapus.
     *
     * @return array{user_ini_clean:bool,mu_plugin_removed:bool}
     */
    public function uninstall(): array
    {
        $iniClean = $this->removeUserIniBlock();
        $muRemoved = $this->removeMuPlugin();
        $loader = $this->dataDir . '/' . self::LOADER_FILENAME;
        if (is_file($loader) && strpos((string) @file_get_contents($loader), self::SIGNATURE) !== false) {
            @unlink($loader);
        }
        return ['user_ini_clean' => $iniClean, 'mu_plugin_removed' => $muRemoved];
    }

    public function prependStatus(): string
    {
        $content = $this->readUserIni();
        if ($content === null) {
            return self::PREPEND_ABSENT;
        }
        if (strpos($content, self::BEGIN_MARKER) !== false) {
            return self::PREPEND_INSTALLED;
        }
        return self::hasForeignPrepend($content) ? self::PREPEND_CONFLICT : self::PREPEND_ABSENT;
    }

    public function userIniPath(): string
    {
        return $this->siteRoot . '/.user.ini';
    }

    public function loaderPath(): string
    {
        return $this->dataDir . '/' . self::LOADER_FILENAME;
    }

    public function muPluginPath(): string
    {
        return $this->muDir . '/' . self::MU_FILENAME;
    }

    private function installUserIni(int $now): string
    {
        $path = $this->userIniPath();
        $existing = $this->readUserIni();
        $original = $existing ?? '';
        $withoutOurs = self::stripBlock($original);

        if (self::hasForeignPrepend($withoutOurs)) {
            return self::PREPEND_CONFLICT;
        }
        $loader = $this->loaderPath();
        if (preg_match('~["\r\n]~', $loader) === 1) {
            return self::PREPEND_UNWRITABLE;
        }

        $this->backupOriginal($existing, $now);

        $block = self::BEGIN_MARKER . "\n"
            . 'auto_prepend_file = "' . $loader . '"' . "\n"
            . self::END_MARKER . "\n";
        $base = rtrim($withoutOurs);
        $content = $base === '' ? $block : $base . "\n\n" . $block;

        if ($content === $original) {
            return self::PREPEND_INSTALLED;
        }
        if (file_exists($path) && !is_writable($path)) {
            return self::PREPEND_UNWRITABLE;
        }
        if (!file_exists($path) && !is_writable($this->siteRoot)) {
            return self::PREPEND_UNWRITABLE;
        }
        return @file_put_contents($path, $content, LOCK_EX) !== false ? self::PREPEND_INSTALLED : self::PREPEND_UNWRITABLE;
    }

    private function removeUserIniBlock(): bool
    {
        $path = $this->userIniPath();
        $content = $this->readUserIni();
        if ($content === null || strpos($content, self::BEGIN_MARKER) === false) {
            return true;
        }
        $remaining = self::stripBlock($content);
        $backup = JsonFile::read($this->dataDir . '/backup/user-ini.php');
        $createdByUs = is_array($backup) && ($backup['existed'] ?? true) === false;

        if (trim($remaining) === '' && $createdByUs) {
            return @unlink($path) || !file_exists($path);
        }
        if (is_array($backup) && isset($backup['content']) && is_string($backup['content']) && rtrim($remaining) === rtrim($backup['content'])) {
            $remaining = $backup['content'];
        }
        if (@file_put_contents($path, $remaining, LOCK_EX) === false) {
            return false;
        }
        $after = $this->readUserIni();
        return $after === null || strpos($after, self::BEGIN_MARKER) === false;
    }

    private function backupOriginal(?string $existing, int $now): void
    {
        $file = $this->dataDir . '/backup/user-ini.php';
        if (is_file($file)) {
            return;
        }
        JsonFile::write(
            $file,
            [
                'existed' => $existing !== null,
                'content' => $existing,
                'saved_at' => $now,
            ]
        );
    }

    private function writeLoaderStub(): bool
    {
        $target = var_export($this->bootstrapFile, true);
        $code = "<?php\n"
            . '// ' . self::SIGNATURE . " (auto_prepend_file). Dibuat otomatis, jangan diubah.\n"
            . "// Bila plugin Guard Go terhapus, file ini tidak melakukan apa-apa.\n"
            . 'if (!defined(\'GUARDGO_SHIELD_LOADED\') && is_file(' . $target . ')) {' . "\n"
            . '    include ' . $target . ";\n"
            . "}\n";
        return @file_put_contents($this->loaderPath(), $code, LOCK_EX) !== false;
    }

    private function writeMuPlugin(): bool
    {
        if (!Fs::ensureDir($this->muDir)) {
            return false;
        }
        $target = var_export($this->bootstrapFile, true);
        $code = "<?php\n"
            . "/**\n"
            . ' * Plugin Name: Guard Go Shield Loader' . "\n"
            . ' * Description: ' . self::SIGNATURE . ' (mode cadangan). Dibuat otomatis oleh Guard Go.' . "\n"
            . " */\n"
            . 'if (!defined(\'GUARDGO_SHIELD_LOADED\') && is_file(' . $target . ')) {' . "\n"
            . "    if (!defined('GUARDGO_SHIELD_VIA')) {\n"
            . "        define('GUARDGO_SHIELD_VIA', 'mu-plugin');\n"
            . "    }\n"
            . '    include ' . $target . ";\n"
            . "}\n";
        return @file_put_contents($this->muPluginPath(), $code, LOCK_EX) !== false;
    }

    private function removeMuPlugin(): bool
    {
        $path = $this->muPluginPath();
        if (!is_file($path)) {
            return true;
        }
        if (strpos((string) @file_get_contents($path), self::SIGNATURE) === false) {
            return false;
        }
        return @unlink($path);
    }

    private function readUserIni(): ?string
    {
        $path = $this->userIniPath();
        if (!is_file($path)) {
            return null;
        }
        $content = @file_get_contents($path);
        return is_string($content) ? $content : null;
    }

    public static function stripBlock(string $content): string
    {
        $pattern = '~(\r?\n)*' . preg_quote(self::BEGIN_MARKER, '~') . '.*?' . preg_quote(self::END_MARKER, '~') . '\r?\n?~s';
        $stripped = preg_replace($pattern, "\n", $content);
        if (!is_string($stripped)) {
            return $content;
        }
        return trim($stripped) === '' ? '' : rtrim($stripped) . "\n";
    }

    public static function hasForeignPrepend(string $content): bool
    {
        return preg_match('~^\s*auto_prepend_file\s*=\s*\S~mi', $content) === 1;
    }
}
