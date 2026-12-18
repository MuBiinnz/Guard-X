<?php

declare(strict_types=1);

namespace GuardGo\Tests\Unit;

use GuardGo\Shield\Config;
use GuardGo\Shield\Request;

/**
 * Korpus serangan wajib terblokir; korpus request sah wajib lolos.
 */
final class EngineCorpusTest extends TestCase
{
    /**
     * @dataProvider attackProvider
     */
    public function testAttackIsBlocked(string $target, string $key, string $value): void
    {
        $result = $this->engine()->inspect($this->buildRequest('public', $target, $key, $value));
        self::assertGreaterThanOrEqual(
            10,
            $result->score,
            sprintf('Serangan lolos (%s %s): %s | aturan: %s', $target, $key, $value, implode(',', $result->ruleIds()))
        );
    }

    /**
     * @dataProvider benignProvider
     */
    public function testBenignIsAllowed(string $context, string $target, string $key, string $value): void
    {
        $result = $this->engine()->inspect($this->buildRequest($context, $target, $key, $value));
        self::assertLessThan(
            10,
            $result->score,
            sprintf('False positive (%s %s %s): %s | aturan: %s', $context, $target, $key, $value, implode(',', $result->ruleIds()))
        );
    }

    /**
     * @return iterable<string,array{string,string,string}>
     */
    public static function attackProvider(): iterable
    {
        foreach (self::readCorpus('attacks.tsv', 3) as $line => $cols) {
            yield 'baris ' . $line => [$cols[0], $cols[1], $cols[2]];
        }
    }

    /**
     * @return iterable<string,array{string,string,string,string}>
     */
    public static function benignProvider(): iterable
    {
        foreach (self::readCorpus('benign.tsv', 4) as $line => $cols) {
            yield 'baris ' . $line => [$cols[0], $cols[1], $cols[2], $cols[3]];
        }
    }

    public function testCorpusSizesAreMeaningful(): void
    {
        self::assertGreaterThanOrEqual(60, count(iterator_to_array(self::attackProvider())));
        self::assertGreaterThanOrEqual(60, count(iterator_to_array(self::benignProvider())));
    }

    /**
     * @return array<int,list<string>>
     */
    private static function readCorpus(string $file, int $columns): array
    {
        $lines = file(dirname(__DIR__) . '/corpus/' . $file, FILE_IGNORE_NEW_LINES);
        self::assertIsArray($lines);
        $out = [];
        foreach ($lines as $index => $line) {
            if ($line === '' || $line[0] === '#') {
                continue;
            }
            $cols = explode("\t", $line, $columns);
            self::assertCount($columns, $cols, 'Format korpus salah di ' . $file . ' baris ' . ($index + 1));
            $out[$index + 1] = $cols;
        }
        return $out;
    }

    private function buildRequest(string $context, string $target, string $key, string $value): Request
    {
        $server = ['REQUEST_URI' => '/'];
        $get = [];
        $post = [];
        $cookies = [];
        $files = [];
        if ($context === 'admin') {
            $server = ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/wp-admin/post.php'];
            $cookies['wordpress_logged_in_abc123'] = 'admin|1700000000|token|hash';
        }
        switch ($target) {
            case Request::TARGET_QUERY:
                $get[$key] = $value;
                break;
            case Request::TARGET_BODY:
                $server['REQUEST_METHOD'] = 'POST';
                $post[$key] = $value;
                break;
            case Request::TARGET_COOKIE:
                $cookies[$key] = $value;
                break;
            case Request::TARGET_PATH:
                $server['REQUEST_URI'] = $value;
                break;
            case Request::TARGET_UA:
                $server['HTTP_USER_AGENT'] = $value;
                break;
            case Request::TARGET_FILENAME:
                $server['REQUEST_METHOD'] = 'POST';
                $files[$key] = ['name' => $value, 'tmp_name' => '', 'error' => 0, 'size' => 10, 'type' => 'application/octet-stream'];
                break;
            default:
                self::fail('Target tidak dikenal: ' . $target);
        }
        return $this->request(['server' => $server, 'get' => $get, 'post' => $post, 'cookies' => $cookies, 'files' => $files], new Config());
    }
}
