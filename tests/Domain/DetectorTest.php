<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Tests\Domain;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SecurityUpdateNotifier\Domain\Detector;
use SecurityUpdateNotifier\Domain\Level;

/**
 * Prüft den Detector gegen das von Hand eingestufte Prüfset aus Etappe 0.
 */
final class DetectorTest extends TestCase
{
    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function fixtureCases(): iterable
    {
        $json = file_get_contents(__DIR__ . '/../fixtures/detector_cases.json');
        self::assertIsString($json);

        /** @var array{cases: list<array{id: string, expected: string, reason: string, description: string}>} $data */
        $data = json_decode($json, true, flags: JSON_THROW_ON_ERROR);

        foreach ($data['cases'] as $case) {
            yield $case['id'] => [$case['description'], $case['expected'], $case['reason']];
        }
    }

    #[DataProvider('fixtureCases')]
    public function testFixture(string $description, string $expected, string $reason): void
    {
        $detection = (new Detector())->detect($description);

        self::assertSame(Level::from($expected), $detection->level, $reason);
    }

    public function testEmptyDescription(): void
    {
        self::assertSame(Level::None, (new Detector())->detect('')->level);
    }

    public function testHitsNameRuleAndLine(): void
    {
        $detection = (new Detector())->detect("### Bugfixes\n\n### Security\n* CSRF-Prüfung ergänzt");

        self::assertSame(Level::Declared, $detection->level);
        self::assertSame('heading', $detection->hits[0]->rule);
        self::assertSame('### Security', $detection->hits[0]->line);
    }

    public function testHugeLineDoesNotBreakDetection(): void
    {
        $line = str_repeat('csrf ', 400_000) . 'behoben'; // ~2 MB in einer Zeile
        $start = microtime(true);

        $detection = (new Detector())->detect("### Security\n" . $line);

        self::assertSame(Level::Declared, $detection->level, 'Überschrift davor wird weiter erkannt');
        self::assertLessThan(2.0, microtime(true) - $start, 'muss zügig fertig werden');
    }

    public function testInvalidUtf8DoesNotThrow(): void
    {
        self::assertSame(Level::None, (new Detector())->detect("\xC3\x28 kaputt")->level);
    }

    public function testInvalidUtf8DoesNotHideASecurityFix(): void
    {
        $detection = (new Detector())->detect("* Umlaut kaputt: \xC3\x28\n### Security\n* XSS behoben");

        self::assertSame(Level::Declared, $detection->level);
        self::assertFalse($detection->incomplete);
    }

    public function testOverlongDescriptionIsMarkedIncomplete(): void
    {
        $detection = (new Detector())->detect(str_repeat("* harmlos\n", 8000));

        self::assertTrue($detection->incomplete);
    }

    public function testNormalDescriptionIsComplete(): void
    {
        self::assertFalse((new Detector())->detect("* Fix: Tippfehler\n* Doku")->incomplete);
    }
}
