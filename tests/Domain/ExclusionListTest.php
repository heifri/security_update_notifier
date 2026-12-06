<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Tests\Domain;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SecurityUpdateNotifier\Domain\ExclusionList;

final class ExclusionListTest extends TestCase
{
    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function keys(): iterable
    {
        yield 'Version' => ['addon:yform@5.0.2', true];
        yield 'Vorabversion' => ['addon:default_addons@2.0.0-dev-2025-01-07', true];
        yield 'ganzes Paket' => ['addon:yform@*', true];
        yield 'Core' => ['core:redaxo@5.21.6', true];
        yield 'falscher Typ' => ['plugin:yform@1.0', false];
        yield 'ohne Version' => ['addon:yform', false];
        yield 'Leerzeichen' => ['addon:yform@5.0 2', false];
        yield 'Einschleusung' => ['addon:<script>@1', false];
        yield 'Sonderzeichen in Version' => ['addon:yform@5.0"<x>', false];
        yield 'Zeilenumbruch am Ende' => ["addon:yform@5.0.2\n", false];
        yield 'überlange Version' => ['addon:yform@' . str_repeat('1', 51), false];
    }

    #[DataProvider('keys')]
    public function testIsValidKey(string $key, bool $expected): void
    {
        self::assertSame($expected, ExclusionList::isValidKey($key));
    }
}
