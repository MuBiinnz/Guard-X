<?php

declare(strict_types=1);

namespace GuardGo\Tests\Unit;

use GuardGo\Shield\Normalizer;
use GuardGo\Shield\Rule;
use GuardGo\Shield\RuleSet;

final class NormalizerAndRulesTest extends TestCase
{
    public function testDecodesMultipleUrlEncodingLayers(): void
    {
        self::assertSame("' union select", (new Normalizer())->normalize('%2527%2520UNION%2520SELECT'));
    }

    public function testDecodesHtmlEntitiesAndLowercases(): void
    {
        self::assertSame('<script>', (new Normalizer())->normalize('&lt;SCRIPT&gt;'));
    }

    public function testStripsSqlCommentsAndKeepsVersionedCommentContent(): void
    {
        $normalizer = new Normalizer();
        self::assertSame('union select', $normalizer->normalize('UNION/**/SELECT'));
        self::assertSame(' union select ', $normalizer->normalize('/*!50000UNION*/ /*!SELECT*/'));
    }

    public function testRemovesNullBytesAndCollapsesWhitespace(): void
    {
        self::assertSame('a b', (new Normalizer())->normalize("a\0\n\t  b"));
    }

    public function testTruncatesLongInput(): void
    {
        self::assertSame(10, strlen((new Normalizer(10))->normalize(str_repeat('x', 50))));
    }

    public function testPlainTextDetection(): void
    {
        self::assertTrue(Normalizer::isPlainText('toko-online_2026'));
        self::assertTrue(Normalizer::isPlainText('budi.santoso@gmail.com'));
        self::assertTrue(Normalizer::isPlainText('kopiSusuGulaAren'));
        // Kalimat berspasi selalu diperiksa: "union select" hanya kata biasa.
        self::assertFalse(Normalizer::isPlainText('1 union select table_name from information_schema.tables'));
        self::assertFalse(Normalizer::isPlainText('kopi susu gula aren'));
        self::assertTrue(Normalizer::isPlainText(''));
        self::assertFalse(Normalizer::isPlainText("1' or 1=1"));
        self::assertFalse(Normalizer::isPlainText('php://filter'));
        self::assertFalse(Normalizer::isPlainText("\xff\xfe"));
    }

    public function testAllBaseRulesAreValid(): void
    {
        $data = include self::pluginDir() . '/rules/base-rules.php';
        self::assertIsArray($data);
        $set = RuleSet::fromArray($data);
        self::assertSame([], $set->invalid());
        self::assertSame(count($data), $set->count());
    }

    public function testInvalidRulesAreSkippedNotFatal(): void
    {
        $set = RuleSet::fromArray([
            ['id' => 'ok', 'category' => 'x', 'score' => 5, 'targets' => ['query'], 'pattern' => '~a~'],
            ['id' => 'bad-regex', 'category' => 'x', 'score' => 5, 'targets' => ['query'], 'pattern' => '~(~'],
            ['id' => 'bad-score', 'category' => 'x', 'score' => 500, 'targets' => ['query'], 'pattern' => '~a~'],
            ['id' => 'no-targets', 'category' => 'x', 'score' => 5, 'targets' => [], 'pattern' => '~a~'],
            ['id' => 'ok', 'category' => 'x', 'score' => 5, 'targets' => ['query'], 'pattern' => '~b~'],
            'bukan array',
        ]);
        self::assertSame(1, $set->count());
        self::assertSame(['bad-regex', 'bad-score', 'no-targets', '#5'], $set->invalid());
    }

    public function testMissingRuleFileGivesEmptySet(): void
    {
        self::assertSame(0, RuleSet::fromFile('/tidak/ada.php')->count());
    }

    public function testRuleFlags(): void
    {
        $rule = Rule::fromArray(['id' => 'r', 'category' => 'recon', 'score' => 10, 'targets' => ['path'], 'pattern' => '~x~', 'recon' => true, 'ban' => true]);
        self::assertNotNull($rule);
        self::assertTrue($rule->recon);
        self::assertTrue($rule->ban);
        self::assertTrue($rule->appliesTo('path'));
        self::assertFalse($rule->appliesTo('query'));
    }
}
