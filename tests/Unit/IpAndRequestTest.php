<?php

declare(strict_types=1);

namespace GuardGo\Tests\Unit;

use GuardGo\Shield\Config;
use GuardGo\Shield\IpResolver;
use GuardGo\Shield\Request;

final class IpAndRequestTest extends TestCase
{
    public function testTrustsCloudflareHeaderOnlyFromCloudflare(): void
    {
        $resolver = new IpResolver(['173.245.48.0/20', '2400:cb00::/32']);
        self::assertSame('203.0.113.9', $resolver->resolve(['REMOTE_ADDR' => '173.245.48.10', 'HTTP_CF_CONNECTING_IP' => '203.0.113.9']));
        self::assertSame('203.0.113.9', $resolver->resolve(['REMOTE_ADDR' => '2400:cb00:1::5', 'HTTP_CF_CONNECTING_IP' => '203.0.113.9']));
        self::assertSame('198.51.100.7', $resolver->resolve(['REMOTE_ADDR' => '198.51.100.7', 'HTTP_CF_CONNECTING_IP' => '1.1.1.1']));
    }

    public function testIgnoresInvalidHeaderAndRemote(): void
    {
        $resolver = new IpResolver(['173.245.48.0/20']);
        self::assertSame('173.245.48.10', $resolver->resolve(['REMOTE_ADDR' => '173.245.48.10', 'HTTP_CF_CONNECTING_IP' => 'bukan-ip']));
        self::assertSame('0.0.0.0', $resolver->resolve(['REMOTE_ADDR' => 'x']));
        self::assertSame('0.0.0.0', $resolver->resolve([]));
        $untrusting = new IpResolver(['173.245.48.0/20'], false);
        self::assertSame('173.245.48.10', $untrusting->resolve(['REMOTE_ADDR' => '173.245.48.10', 'HTTP_CF_CONNECTING_IP' => '203.0.113.9']));
    }

    public function testCidrMatching(): void
    {
        self::assertTrue(IpResolver::inRange('10.1.2.3', '10.0.0.0/8'));
        self::assertFalse(IpResolver::inRange('11.1.2.3', '10.0.0.0/8'));
        self::assertTrue(IpResolver::inRange('192.168.1.130', '192.168.1.128/25'));
        self::assertFalse(IpResolver::inRange('192.168.1.127', '192.168.1.128/25'));
        self::assertTrue(IpResolver::inRange('203.0.113.5', '203.0.113.5'));
        self::assertTrue(IpResolver::inRange('2a06:98c7::1', '2a06:98c0::/29'));
        self::assertFalse(IpResolver::inRange('2a06:98c8::1', '2a06:98c0::/29'));
        self::assertTrue(IpResolver::inRange('1.2.3.4', '0.0.0.0/0'));
        self::assertFalse(IpResolver::inRange('1.2.3.4', '2400:cb00::/32'));
        self::assertFalse(IpResolver::inRange('1.2.3.4', '1.2.3.0/33'));
        self::assertFalse(IpResolver::inRange('1.2.3.4', '1.2.3.0/abc'));
        self::assertFalse(IpResolver::inRange('bukan', '1.2.3.0/24'));
    }

    public function testCloudflareRangesFileIsValid(): void
    {
        $ranges = include self::pluginDir() . '/data/cloudflare-ips.php';
        self::assertIsArray($ranges);
        self::assertCount(22, $ranges);
        foreach ($ranges as $range) {
            self::assertIsString($range);
            self::assertTrue(IpResolver::inRange(explode('/', $range)[0], $range), $range);
        }
    }

    public function testPasswordFieldsAreNeverInspected(): void
    {
        $request = $this->request(['server' => ['REQUEST_METHOD' => 'POST'], 'post' => ['log' => 'budi', 'pwd' => "' or 1=1--", 'user[password]' => 'x']]);
        $keys = array_column($request->inputs, 'key');
        self::assertContains('log', $keys);
        self::assertNotContains('pwd', $keys);
    }

    public function testWordPressCookiesAreSkippedButDetected(): void
    {
        $request = $this->request(['cookies' => ['wordpress_logged_in_abc' => "x' or '1'='1", 'custom' => 'nilai']]);
        self::assertTrue($request->loggedInCookie);
        $cookieKeys = [];
        foreach ($request->inputs as $input) {
            if ($input['target'] === Request::TARGET_COOKIE) {
                $cookieKeys[] = $input['key'];
            }
        }
        self::assertSame(['custom'], $cookieKeys);
    }

    public function testJsonBodyIsFlattened(): void
    {
        $request = $this->request(['server' => ['REQUEST_METHOD' => 'POST'], 'raw' => '{"title":"x","meta":{"note":"<script>"}}']);
        $values = array_column($request->inputs, 'value', 'key');
        self::assertSame('<script>', $values['meta[note]'] ?? null);
    }

    public function testInvalidJsonBecomesRawBody(): void
    {
        $request = $this->request(['server' => ['REQUEST_METHOD' => 'POST'], 'raw' => 'bukan json']);
        $values = array_column($request->inputs, 'value', 'key');
        self::assertSame('bukan json', $values['raw_body'] ?? null);
    }

    public function testInputLimitsAreEnforced(): void
    {
        $config = new Config(['max_inputs' => 3, 'max_value_bytes' => 300]);
        $get = [];
        for ($i = 0; $i < 10; $i++) {
            $get['k' . $i] = str_repeat('a', 1000);
        }
        $request = $this->request(['get' => $get], $config);
        self::assertCount(3, $request->query);
        foreach ($request->inputs as $input) {
            self::assertLessThanOrEqual(4096, strlen($input['value']));
            if ($input['target'] === Request::TARGET_QUERY && strpos($input['key'], '#') === false) {
                self::assertSame(300, strlen($input['value']));
            }
        }
    }

    public function testNestedArraysAndScalarTypes(): void
    {
        $request = $this->request(['get' => ['a' => ['b' => ['c' => 'd']], 'n' => 5, 'f' => 1.5, 't' => true]]);
        self::assertSame(['a[b][c]' => 'd', 'n' => '5', 'f' => '1.5', 't' => '1'], $request->query);
    }

    public function testReadJsonBodyRespectsContentTypeAndSize(): void
    {
        self::assertNull(Request::readJsonBody(['CONTENT_TYPE' => 'text/html', 'CONTENT_LENGTH' => '10'], 100));
        self::assertNull(Request::readJsonBody(['CONTENT_TYPE' => 'application/json', 'CONTENT_LENGTH' => '1000'], 100));
        self::assertNull(Request::readJsonBody(['CONTENT_TYPE' => 'application/json', 'CONTENT_LENGTH' => '0'], 100));
    }

    public function testAdminEditorContext(): void
    {
        $cookie = ['wordpress_logged_in_x' => 'v'];
        self::assertTrue($this->request(['server' => ['REQUEST_URI' => '/wp-admin/post.php'], 'cookies' => $cookie])->isAdminEditorContext());
        self::assertTrue($this->request(['server' => ['REQUEST_URI' => '/wp-json/wp/v2/posts/1'], 'cookies' => $cookie])->isAdminEditorContext());
        self::assertTrue($this->request(['server' => ['REQUEST_URI' => '/?rest_route=/wp/v2/posts'], 'get' => ['rest_route' => '/wp/v2/posts'], 'cookies' => $cookie])->isAdminEditorContext());
        self::assertFalse($this->request(['server' => ['REQUEST_URI' => '/wp-admin/post.php']])->isAdminEditorContext());
        self::assertFalse($this->request(['server' => ['REQUEST_URI' => '/contact/'], 'cookies' => $cookie])->isAdminEditorContext());
    }
}
