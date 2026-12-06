<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Tests\Domain;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use SecurityUpdateNotifier\Domain\AdvisoryParser;

final class AdvisoryParserTest extends TestCase
{
    public function testEmptyAnswersMeanNoAdvisories(): void
    {
        self::assertSame([], AdvisoryParser::parse(['advisories' => []], 'redaxo/source'));
        self::assertSame([], AdvisoryParser::parse(['advisories' => ['redaxo/source' => []]], 'redaxo/source'));
    }

    public function testAdvisoriesAreReadAndSanitized(): void
    {
        $list = AdvisoryParser::parse(['advisories' => ['redaxo/source' => [
            ['remoteId' => 'GHSA-abcd-efgh-ijkl', 'title' => 'XSS <script>x</script>im Backend', 'severity' => 'high', 'affectedVersions' => '<5.21.6', 'link' => 'https://github.com/advisories/GHSA-abcd-efgh-ijkl', 'neuesFeld' => 1],
            ['title' => 'ohne Versionsbereich'],
        ]]], 'redaxo/source');

        self::assertCount(1, $list);
        self::assertSame('GHSA-abcd-efgh-ijkl', $list[0]->id);
        self::assertStringNotContainsString('<', $list[0]->title);
        self::assertSame('https://github.com/advisories/GHSA-abcd-efgh-ijkl', $list[0]->link);
    }

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function unknownFormats(): iterable
    {
        yield 'kein Array' => ['Fehler'];
        yield 'Schlüssel fehlt' => [['data' => []]];
        yield 'advisories kein Array' => [['advisories' => 'x']];
        yield 'Liste kein Array' => [['advisories' => ['redaxo/source' => 'x']]];
        yield 'nur Einträge ohne Bereich' => [['advisories' => ['redaxo/source' => [['title' => 'a'], ['title' => 'b']]]]];
    }

    #[DataProvider('unknownFormats')]
    public function testUnknownFormatIsAnError(mixed $data): void
    {
        $this->expectException(RuntimeException::class);
        AdvisoryParser::parse($data, 'redaxo/source');
    }

    public function testPresentPackageKeyWithNullIsAnError(): void
    {
        $this->expectException(RuntimeException::class);
        AdvisoryParser::parse(['advisories' => ['redaxo/source' => null]], 'redaxo/source');
    }

    public function testOtherPackagesOnlyMeansNoAdvisories(): void
    {
        self::assertSame([], AdvisoryParser::parse(['advisories' => ['anderes/paket' => 123]], 'redaxo/source'));
    }

    public function testSkippedEntriesAreCounted(): void
    {
        $list = AdvisoryParser::parse(['advisories' => ['redaxo/source' => [
            ['remoteId' => 'GHSA-a', 'affectedVersions' => '<5.21.6'],
            ['remoteId' => 'GHSA-b'],
            'Müll',
        ]]], 'redaxo/source', $skipped);

        self::assertCount(1, $list);
        self::assertSame(2, $skipped);
    }

    public function testOverlongConstraintIsNotTruncatedButMarked(): void
    {
        $list = AdvisoryParser::parse(['advisories' => ['redaxo/source' => [
            ['remoteId' => 'GHSA-a', 'affectedVersions' => str_repeat('<5.21.6,', 100)],
        ]]], 'redaxo/source');

        self::assertSame(AdvisoryParser::TOO_LONG, $list[0]->affectedVersions);
    }
}
