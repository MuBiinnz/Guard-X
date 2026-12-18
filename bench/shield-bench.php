<?php

/**
 * Benchmark Shield: ukur waktu pemeriksaan per request dan gagal bila p95
 * melewati anggaran (default 5 ms, sesuai PRD).
 *
 * Pemakaian: php bench/shield-bench.php [iterasi] [anggaran_ms]
 */

declare(strict_types=1);

require dirname(__DIR__) . '/src/autoload.php';

use GuardGo\Shield\Bootstrap;
use GuardGo\Shield\Config;
use GuardGo\Shield\Engine;
use GuardGo\Shield\IpResolver;
use GuardGo\Shield\Normalizer;
use GuardGo\Shield\Request;
use GuardGo\Shield\RuleSet;

$iterations = max(100, (int) ($argv[1] ?? 2000));
$budgetMs = (float) ($argv[2] ?? 5.0);
$pluginDir = dirname(__DIR__);

$config = new Config();
$rules = RuleSet::fromFile($pluginDir . '/rules/base-rules.php');
$engine = new Engine($rules, new Normalizer($config->int('max_value_bytes')), $config->int('block_threshold'));
$resolver = new IpResolver(Bootstrap::cloudflareRanges($pluginDir));

$scenarios = [
    'halaman biasa' => [
        ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/produk/kaos-polos/?utm_source=ig', 'REMOTE_ADDR' => '198.51.100.1', 'HTTP_USER_AGENT' => 'Mozilla/5.0 Chrome/131.0'],
        ['utm_source' => 'ig'],
        [],
    ],
    'checkout WooCommerce' => [
        ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/?wc-ajax=checkout', 'REMOTE_ADDR' => '198.51.100.2', 'HTTP_USER_AGENT' => 'Mozilla/5.0 Safari/604.1'],
        ['wc-ajax' => 'checkout'],
        [
            'billing_first_name' => 'Budi',
            'billing_last_name' => 'Santoso',
            'billing_address_1' => 'Jl. Sudirman Kav. 52-53, Lt. 3 #12',
            'billing_city' => 'Jakarta Selatan',
            'billing_postcode' => '12190',
            'billing_phone' => '+62 812-3456-7890',
            'billing_email' => 'budi.santoso@gmail.com',
            'order_comments' => 'Tolong kirim sebelum jam 5 sore ya, rumah pagar hijau (sebelah warung).',
            'payment_method' => 'midtrans',
            'woocommerce-process-checkout-nonce' => 'a1b2c3d4e5',
            '_wp_http_referer' => '/checkout/',
        ],
    ],
    'komentar panjang' => [
        ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/wp-comments-post.php', 'REMOTE_ADDR' => '198.51.100.3', 'HTTP_USER_AGENT' => 'Mozilla/5.0 Firefox/133.0'],
        [],
        ['comment' => str_repeat('Artikelnya sangat membantu, terima kasih sudah berbagi tips keamanan WordPress. ', 60), 'author' => 'Siti', 'email' => 'siti@example.com', 'comment_post_ID' => '42'],
    ],
    'serangan SQLi' => [
        ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/?id=1', 'REMOTE_ADDR' => '203.0.113.9', 'HTTP_USER_AGENT' => 'Mozilla/5.0'],
        ['id' => "1' UNION SELECT user_login,user_pass FROM wp_users-- -"],
        [],
    ],
];

$failed = false;
foreach ($scenarios as $name => [$server, $get, $post]) {
    $samples = [];
    for ($i = 0; $i < $iterations; $i++) {
        $start = hrtime(true);
        $request = Request::fromArrays($config, $resolver, $server, $get, $post, [], []);
        $engine->inspect($request);
        $samples[] = (hrtime(true) - $start) / 1e6;
    }
    sort($samples);
    $p50 = $samples[(int) floor(0.50 * (count($samples) - 1))];
    $p95 = $samples[(int) floor(0.95 * (count($samples) - 1))];
    $ok = $p95 <= $budgetMs;
    $failed = $failed || !$ok;
    printf("%-22s p50 %.3f ms | p95 %.3f ms %s\n", $name, $p50, $p95, $ok ? 'OK' : 'MELEWATI ANGGARAN');
}

printf("Aturan aktif: %d | iterasi per skenario: %d | anggaran p95: %.1f ms\n", $rules->count(), $iterations, $budgetMs);
exit($failed ? 1 : 0);
