<?php

/**
 * Gagal (exit 1) bila cakupan baris di file clover di bawah ambang.
 *
 * Pemakaian: php tools/coverage-check.php build/clover.xml 85
 */

declare(strict_types=1);

$file = $argv[1] ?? 'build/clover.xml';
$threshold = (float) ($argv[2] ?? 85);

if (!is_file($file)) {
    fwrite(STDERR, "File coverage tidak ditemukan: {$file}\n");
    exit(1);
}
$xml = simplexml_load_file($file);
if ($xml === false || !isset($xml->project->metrics)) {
    fwrite(STDERR, "File coverage tidak valid.\n");
    exit(1);
}
$metrics = $xml->project->metrics;
$statements = (int) $metrics['statements'];
$covered = (int) $metrics['coveredstatements'];
$percent = $statements > 0 ? $covered / $statements * 100 : 0.0;

printf("Cakupan baris: %.2f%% (%d/%d), ambang %.2f%%\n", $percent, $covered, $statements, $threshold);
exit($percent + 1e-9 >= $threshold ? 0 : 1);
