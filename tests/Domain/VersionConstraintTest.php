<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Tests\Domain;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SecurityUpdateNotifier\Domain\VersionConstraint;

final class VersionConstraintTest extends TestCase
{
    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function cases(): iterable
    {
        // Bereiche wie im Packagist-Dump aus Etappe 0
        yield '<=5.21.1 trifft 5.21.1' => ['5.21.1', '<=5.21.1', true];
        yield '<=5.21.1 trifft 5.21.2 nicht' => ['5.21.2', '<=5.21.1', false];
        yield 'Bereich trifft Mitte' => ['5.19.0', '>=5.18.2,<5.21.1', true];
        yield 'Bereich: obere Grenze offen' => ['5.21.1', '>=5.18.2,<5.21.1', false];
        yield '<5.21.0 trifft 5.21.1 nicht' => ['5.21.1', '<5.21.0', false];
        yield 'Beta als Untergrenze' => ['5.13.0', '>=5.12.0-beta1,<=5.18.1', true];
        yield 'ODER, zweite Alternative' => ['6.0.5', '<5.0|>=6.0,<6.1', true];
        yield 'ODER, keine Alternative' => ['5.5.0', '<5.0|>=6.0,<6.1', false];
        yield 'ohne Operator = gleich' => ['5.21.1', '5.21.1', true];
        yield 'leer trifft nichts' => ['5.21.1', '', false];
    }

    #[DataProvider('cases')]
    public function testMatches(string $version, string $constraint, bool $expected): void
    {
        $matcher = new VersionConstraint(static fn (string $a, string $b): int => version_compare($a, $b));

        self::assertSame($expected, $matcher->matches($version, $constraint));
    }

    /**
     * @return iterable<array{string, bool}>
     */
    public static function supportCases(): iterable
    {
        yield ['<=5.21.1', true];
        yield ['>=5.18.2,<5.21.1', true];
        yield ['<5.0|>=6.0,<6.1', true];
        yield ['>=5.0.0-beta1 <5.12.0', true];
        yield ['^5.18', false];
        yield ['~5.18.2', false];
        yield ['5.18.*', false];
        yield ['5.18 - 5.20', false];
        yield ['', false];
        yield ['>=5.0|', false];
        yield ['5.18.x', false];
        yield ['<5.18.X', false];
        yield ['>=5.0.0-RC.1,<5.1', true];
        yield ['(zu lang)', false];
    }

    #[DataProvider('supportCases')]
    public function testIsSupported(string $constraint, bool $expected): void
    {
        self::assertSame($expected, VersionConstraint::isSupported($constraint));
    }
}
