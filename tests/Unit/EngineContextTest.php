<?php

declare(strict_types=1);

namespace GuardGo\Tests\Unit;

use GuardGo\Shield\Config;
use GuardGo\Shield\Engine;
use GuardGo\Shield\Normalizer;
use GuardGo\Shield\RuleSet;

final class EngineContextTest extends TestCase
{
    public function testAuthorEnumerationIsDetectedForVisitors(): void
    {
        $result = $this->engine()->inspect($this->request(['get' => ['author' => '1']]));
        self::assertTrue($result->has('recon-author-enum'));
        self::assertTrue($result->recon);
        self::assertFalse($result->ban);
    }

    public function testAuthorParamIgnoredForLoggedInUsersAndAdminPaths(): void
    {
        $loggedIn = $this->engine()->inspect($this->request(['get' => ['author' => '1'], 'cookies' => ['wordpress_logged_in_x' => 'v']]));
        self::assertFalse($loggedIn->has('recon-author-enum'));

        $admin = $this->engine()->inspect($this->request(['server' => ['REQUEST_URI' => '/wp-admin/edit.php?author=1'], 'get' => ['author' => '1']]));
        self::assertFalse($admin->has('recon-author-enum'));

        $slug = $this->engine()->inspect($this->request(['get' => ['author' => 'budi']]));
        self::assertFalse($slug->has('recon-author-enum'));
    }

    public function testRestUserListingIsDetected(): void
    {
        $path = $this->engine()->inspect($this->request(['server' => ['REQUEST_URI' => '/wp-json/wp/v2/users']]));
        self::assertTrue($path->has('recon-rest-users'));

        $route = $this->engine()->inspect($this->request(['server' => ['REQUEST_URI' => '/?rest_route=/wp/v2/users/1'], 'get' => ['rest_route' => '/wp/v2/users/1']]));
        self::assertTrue($route->has('recon-rest-users'));

        $editor = $this->engine()->inspect($this->request([
            'server' => ['REQUEST_URI' => '/wp-json/wp/v2/users?who=authors'],
            'get' => ['who' => 'authors'],
            'cookies' => ['wordpress_logged_in_x' => 'v'],
        ]));
        self::assertFalse($editor->has('recon-rest-users'));
    }

    public function testAdminContextStillBlocksSqlInjection(): void
    {
        $request = $this->request([
            'server' => ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/wp-admin/admin-ajax.php'],
            'post' => ['id' => "1 UNION SELECT user_pass FROM wp_users"],
            'cookies' => ['wordpress_logged_in_x' => 'v'],
        ]);
        self::assertGreaterThanOrEqual(10, $this->engine()->inspect($request)->score);
    }

    public function testAdminRelaxationDoesNotApplyToQueryString(): void
    {
        $request = $this->request([
            'server' => ['REQUEST_URI' => '/wp-admin/post.php'],
            'get' => ['x' => '<script>alert(1)</script>'],
            'cookies' => ['wordpress_logged_in_x' => 'v'],
        ]);
        self::assertGreaterThanOrEqual(10, $this->engine()->inspect($request)->score);
    }

    public function testForgedCookieOnPublicPathGetsNoRelaxation(): void
    {
        $request = $this->request([
            'server' => ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/wp-comments-post.php'],
            'post' => ['comment' => '<script>alert(1)</script>'],
            'cookies' => ['wordpress_logged_in_x' => 'palsu'],
        ]);
        self::assertGreaterThanOrEqual(10, $this->engine()->inspect($request)->score);
    }

    public function testUploadWithPhpContentIsBlocked(): void
    {
        $dir = $this->tempDir();
        $tmp = $dir . '/upload.tmp';
        file_put_contents($tmp, "GIF89a\n<?php echo shell_exec(\$_GET['c']); ?>");
        $request = $this->request([
            'server' => ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/wp-admin/async-upload.php'],
            'files' => ['async-upload' => ['name' => 'kucing.gif', 'tmp_name' => $tmp, 'error' => 0, 'size' => 50, 'type' => 'image/gif']],
        ]);
        $result = $this->engine()->inspect($request);
        self::assertTrue($result->has('upload-php-content'));
        self::assertGreaterThanOrEqual(10, $result->score);
    }

    public function testCleanUploadPasses(): void
    {
        $dir = $this->tempDir();
        $tmp = $dir . '/upload.tmp';
        file_put_contents($tmp, "\x89PNG\r\n\x1a\n" . str_repeat("\x00\x01", 200));
        $request = $this->request([
            'server' => ['REQUEST_METHOD' => 'POST'],
            'files' => ['file' => ['name' => ['a.png', 'b.png'], 'tmp_name' => [$tmp, ''], 'error' => [0, 0], 'size' => [10, 0], 'type' => ['image/png', 'image/png']]],
        ]);
        self::assertSame(0, $this->engine()->inspect($request)->score);
    }

    public function testEachRuleCountsOnce(): void
    {
        $request = $this->request(['get' => ['a' => '<script>x</script>', 'b' => '<script>y</script>']]);
        $result = $this->engine()->inspect($request);
        self::assertSame(['xss-script-tag'], $result->ruleIds());
        self::assertSame(10, $result->score);
    }

    public function testDisabledRuleIsSkipped(): void
    {
        $config = new Config(['disabled_rules' => ['xss-script-tag']]);
        $result = $this->engine($config)->inspect($this->request(['get' => ['a' => '<script>x</script>']], $config));
        self::assertFalse($result->has('xss-script-tag'));
    }

    public function testEmptyRuleSetNeverBlocks(): void
    {
        $engine = new Engine(new RuleSet([]), new Normalizer(), 10);
        self::assertSame(0, $engine->inspect($this->request(['get' => ['id' => "1' or '1'='1"]]))->score);
    }

    public function testParameterNamesAreInspected(): void
    {
        $result = $this->engine()->inspect($this->request(['get' => ['<script>alert(1)</script>' => '1']]));
        self::assertTrue($result->has('xss-script-tag'));
    }

    public function testMatchSampleIsTruncated(): void
    {
        $result = $this->engine()->inspect($this->request(['get' => ['q' => '<script>' . str_repeat('A', 1000)]]));
        self::assertNotEmpty($result->matches);
        self::assertLessThanOrEqual(200, strlen($result->matches[0]['sample']));
    }
}
