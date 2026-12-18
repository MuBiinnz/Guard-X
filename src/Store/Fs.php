<?php

declare(strict_types=1);

namespace GuardGo\Store;

/**
 * Utilitas filesystem kecil.
 */
final class Fs
{
    public static function ensureDir(string $dir): bool
    {
        if (is_dir($dir)) {
            return true;
        }
        if (@mkdir($dir, 0755, true)) {
            return true;
        }
        return is_dir($dir);
    }

    /**
     * Siapkan folder data dengan perlindungan akses web.
     */
    public static function ensureProtectedDir(string $dir): bool
    {
        if (!self::ensureDir($dir)) {
            return false;
        }
        $htaccess = $dir . '/.htaccess';
        if (!is_file($htaccess)) {
            $rules = "# Guard Go: akses langsung ditolak\n"
                . "<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n"
                . "<IfModule !mod_authz_core.c>\n    Order allow,deny\n    Deny from all\n</IfModule>\n";
            @file_put_contents($htaccess, $rules, LOCK_EX);
        }
        $index = $dir . '/index.php';
        if (!is_file($index)) {
            @file_put_contents($index, "<?php\n// Silence is golden.\n", LOCK_EX);
        }
        return true;
    }

    /**
     * Hapus folder secara rekursif. Hanya untuk folder milik Guard Go.
     */
    public static function removeTree(string $dir, string $requiredSuffix): bool
    {
        $real = realpath($dir);
        if ($real === false || !is_dir($real)) {
            return true;
        }
        $suffix = DIRECTORY_SEPARATOR . $requiredSuffix;
        if (substr($real, -strlen($suffix)) !== $suffix) {
            return false;
        }
        $items = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($real, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($items as $item) {
            if (!$item instanceof \SplFileInfo) {
                continue;
            }
            if ($item->isDir() && !$item->isLink()) {
                @rmdir($item->getPathname());
            } else {
                @unlink($item->getPathname());
            }
        }
        return @rmdir($real);
    }
}
