<?php

declare(strict_types=1);

namespace GuardGo\Tests\Unit;

use GuardGo\Shield\Config;
use GuardGo\Store\ConfigRepository;
use GuardGo\WordPress\Installer;

/**
 * Uji ujung ke ujung: server PHP sungguhan dengan auto_prepend_file menuju
 * stub pemuat buatan Installer, persis seperti di hosting.
 */
final class HttpIntegrationTest extends TestCase
{
    /** @var resource|null */
    private $process = null;
    private int $port = 0;
    private string $root = '';

    protected function setUp(): void
    {
        parent::setUp();
        if (!function_exists('proc_open') || !function_exists('curl_init')) {
            self::markTestSkipped('proc_open atau curl tidak tersedia.');
        }
        $this->root = $this->tempDir();
        mkdir($this->root . '/wp-content/mu-plugins', 0755, true);
        file_put_contents($this->root . '/index.php', "<?php\necho 'halo:' . (defined('GUARDGO_SHIELD_VIA') ? GUARDGO_SHIELD_VIA : 'tanpa-shield');\n");
        // Catatan: file statis yang benar-benar ada dilayani web server tanpa PHP,
        // jadi tidak terlihat oleh Shield (ditangani hardening dan Cloudflare).
        // Server bawaan PHP tidak menerapkan auto_prepend_file ke router, jadi
        // path pengintaian diuji lewat PATH_INFO: /index.php/.env

        $dataDir = $this->root . '/wp-content/guard-go-data';
        $installer = new Installer($this->root, $this->root . '/wp-content/mu-plugins', self::pluginDir() . '/shield/bootstrap.php', $dataDir);
        $installer->install(time());
        (new ConfigRepository($dataDir))->save(new Config(['mode' => Config::MODE_ENFORCE]));

        $this->port = self::freePort();
        $command = [
            PHP_BINARY,
            '-d', 'auto_prepend_file=' . $installer->loaderPath(),
            '-d', 'variables_order=EGPCS',
            '-S', '127.0.0.1:' . $this->port,
            '-t', $this->root,
        ];
        $env = array_merge(getenv(), ['GUARDGO_DATA_DIR' => $dataDir]);
        $process = proc_open($command, [0 => ['pipe', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, $this->root, $env);
        if (!is_resource($process)) {
            self::markTestSkipped('Server PHP tidak bisa dijalankan.');
        }
        $this->process = $process;
        $deadline = microtime(true) + 5;
        while (microtime(true) < $deadline) {
            $socket = @fsockopen('127.0.0.1', $this->port);
            if ($socket !== false) {
                fclose($socket);
                return;
            }
            usleep(50000);
        }
        self::markTestSkipped('Server PHP tidak siap.');
    }

    protected function tearDown(): void
    {
        if (is_resource($this->process)) {
            proc_terminate($this->process);
            proc_close($this->process);
        }
        parent::tearDown();
    }

    public function testNormalRequestPassesThroughShield(): void
    {
        [$status, $body] = $this->get('/?s=kaos+polos');
        self::assertSame(200, $status);
        self::assertSame('halo:prepend', $body);
    }

    public function testAttackGets403WithReference(): void
    {
        [$status, $body] = $this->get('/?id=' . rawurlencode("1' OR '1'='1"));
        self::assertSame(403, $status);
        self::assertStringContainsString('Akses ditolak', $body);
        self::assertMatchesRegularExpression('~<code>[a-f0-9]{12}</code>~', $body);
    }

    public function testPostBodyAttackIsBlocked(): void
    {
        [$status] = $this->post('/', ['comment' => '<script>alert(1)</script>']);
        self::assertSame(403, $status);
    }

    public function testSpoofedCloudflareHeaderCannotDodgeBan(): void
    {
        [$status] = $this->get('/index.php/.env');
        self::assertSame(403, $status);
        [$status] = $this->get('/?s=halo', ['CF-Connecting-IP: 203.0.113.50']);
        self::assertSame(403, $status, 'IP asli tetap diblokir; header CF palsu diabaikan');
    }

    public function testPasswordFieldWithSqlCharactersIsNotBlocked(): void
    {
        [$status, $body] = $this->post('/', ['log' => 'budi', 'pwd' => "' OR '1'='1 --"]);
        self::assertSame(200, $status);
        self::assertSame('halo:prepend', $body);
    }

    /**
     * @param list<string> $headers
     * @return array{int,string}
     */
    private function get(string $path, array $headers = []): array
    {
        return $this->send($path, null, $headers);
    }

    /**
     * @param array<string,string> $fields
     * @return array{int,string}
     */
    private function post(string $path, array $fields): array
    {
        return $this->send($path, http_build_query($fields), []);
    }

    /**
     * @param list<string> $headers
     * @return array{int,string}
     */
    private function send(string $path, ?string $postBody, array $headers): array
    {
        $curl = curl_init('http://127.0.0.1:' . $this->port . $path);
        self::assertNotFalse($curl);
        curl_setopt_array($curl, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 10,
            CURLOPT_PROXY => '',
            CURLOPT_NOPROXY => '*',
            CURLOPT_HTTPHEADER => array_merge(['User-Agent: Mozilla/5.0 GuardGoTest'], $headers),
        ]);
        if ($postBody !== null) {
            curl_setopt($curl, CURLOPT_POST, true);
            curl_setopt($curl, CURLOPT_POSTFIELDS, $postBody);
        }
        $body = curl_exec($curl);
        $status = (int) curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        curl_close($curl);
        return [$status, is_string($body) ? $body : ''];
    }

    private static function freePort(): int
    {
        $socket = stream_socket_server('tcp://127.0.0.1:0');
        self::assertNotFalse($socket);
        $name = (string) stream_socket_get_name($socket, false);
        fclose($socket);
        return (int) substr($name, strrpos($name, ':') + 1);
    }
}
