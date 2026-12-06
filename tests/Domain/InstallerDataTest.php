<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Tests\Domain;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use SecurityUpdateNotifier\Domain\InstallerData;

final class InstallerDataTest extends TestCase
{
    /**
     * @return iterable<string, array{mixed}>
     */
    public static function plausibleLists(): iterable
    {
        yield 'heutiges Format' => [['yform' => ['name' => 'YForm', 'files' => [7198 => ['version' => '5.0.2', 'description' => '…', 'path' => 'x', 'checksum' => 'y']]]]];
        yield 'neue Felder dazu' => [['yform' => ['files' => [1 => ['version' => '5.0.2', 'signature' => 'abc', 'php' => '>=8.3']], 'license' => 'MIT']]];
        yield 'ohne Beschreibung' => [['yform' => ['files' => [['version' => '5.0.2']]]]];
        yield 'Version als Zahl' => [['demo' => ['files' => [['version' => 2]]]]];
        yield 'ein kaputtes, ein gutes Paket' => [['kaputt' => 'x', 'gut' => ['files' => [['version' => '1.0']]]]];
    }

    #[DataProvider('plausibleLists')]
    public function testLenientAcceptance(mixed $packages): void
    {
        InstallerData::assertPlausiblePackageList($packages);
        $this->addToAssertionCount(1);
    }

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function implausibleLists(): iterable
    {
        yield 'null' => [null];
        yield 'leer' => [[]];
        yield 'Text' => ['Wartungsarbeiten'];
        yield 'Versionen umbenannt' => [['yform' => ['releases' => [['version' => '5.0.2']]]]];
        yield 'Versionsnummer umbenannt' => [['yform' => ['files' => [['ver' => '5.0.2']]]]];
    }

    #[DataProvider('implausibleLists')]
    public function testUnusableDataIsRejected(mixed $packages): void
    {
        $this->expectException(RuntimeException::class);
        InstallerData::assertPlausiblePackageList($packages);
    }

    public function testVersionsSkipsBrokenEntries(): void
    {
        $versions = InstallerData::versions([['version' => '1.0', 'description' => 'a'], ['description' => 'ohne'], 'Müll', ['version' => '1.1', 'description' => ['kein', 'Text']]]);

        self::assertCount(2, $versions);
        self::assertSame('1.1', $versions[1]->version);
        self::assertSame('', $versions[1]->description);
    }

    public function testVersionsStrictAcceptsEmptyList(): void
    {
        self::assertSame([], InstallerData::versionsStrict([], 'Core'), 'keine neueren Versionen = aktuell');
    }

    public function testVersionsStrictRejectsEntriesWithoutVersion(): void
    {
        $this->expectException(RuntimeException::class);
        InstallerData::versionsStrict([['ver' => '5.21.6']], 'Core');
    }

    public function testVersionsStrictRejectsUnexpectedType(): void
    {
        $this->expectException(RuntimeException::class);
        InstallerData::versionsStrict('5.21.6', 'Core');
    }

    public function testVersionsStrictAcceptsMissingList(): void
    {
        self::assertSame([], InstallerData::versionsStrict(null, 'Core'));
        self::assertSame([], InstallerData::versionsStrict('', 'Core'));
    }

    public function testDescriptionIsRepairedAndLimitedEarly(): void
    {
        $versions = InstallerData::versions([
            ['version' => '1.0', 'description' => "kaputt: \xC3\x28"],
            ['version' => '1.1', 'description' => str_repeat('a', 200_000)],
        ]);

        self::assertTrue(mb_check_encoding($versions[0]->description, 'UTF-8'));
        self::assertLessThan(70_000, strlen($versions[1]->description));
    }
}
