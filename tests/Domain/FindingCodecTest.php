<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Tests\Domain;

use PHPUnit\Framework\TestCase;
use SecurityUpdateNotifier\Domain\Advisory;
use SecurityUpdateNotifier\Domain\Finding;
use SecurityUpdateNotifier\Domain\FindingCodec;
use SecurityUpdateNotifier\Domain\Level;
use SecurityUpdateNotifier\Domain\Reason;

final class FindingCodecTest extends TestCase
{
    public function testRoundTrip(): void
    {
        $finding = new Finding('core', 'redaxo', '5.21.1', '5.21.6', Level::Declared,
            [new Reason('5.21.6', Level::Declared, 'Session-IDs im Klartext')],
            [new Advisory('GHSA-4f5f-j737-pm58', 'ORDER BY', 'medium', '<=5.21.1', 'https://example.test')],
        );

        self::assertEquals([$finding], FindingCodec::decode(FindingCodec::encode([$finding])));
    }

    public function testBrokenEntriesAreSkipped(): void
    {
        $decoded = FindingCodec::decode([
            'Müll',
            ['type' => 'addon', 'package' => 'x'],
            ['type' => 'addon', 'package' => 'y', 'installed' => '1', 'target' => '2', 'level' => 'unbekannt'],
            ['type' => 'addon', 'package' => 'z', 'installed' => '1', 'target' => '2', 'level' => 'suspected', 'reasons' => 'kein Array'],
        ]);

        self::assertCount(1, $decoded);
        self::assertSame('z', $decoded[0]->package);
        self::assertSame([], $decoded[0]->reasons);
    }

    public function testDecodeOfNothing(): void
    {
        self::assertSame([], FindingCodec::decode(null));
    }

    public function testRoundTripKeepsLatestVersion(): void
    {
        $finding = new Finding('core', 'redaxo', '5.21.1', '5.21.6', Level::Declared, [], [], '5.21.7', true);

        self::assertEquals([$finding], FindingCodec::decode(FindingCodec::encode([$finding])));
    }

    public function testStoredDataIsSanitizedAgainOnDecode(): void
    {
        $decoded = FindingCodec::decode([
            ['type' => 'core', 'package' => 'redaxo', 'installed' => '5.21.1', 'target' => '5.21.6', 'level' => 'declared',
                'reasons' => [['version' => '5.21.6', 'level' => 'declared', 'text' => '<b>fett</b>']],
                'advisories' => [['id' => 'GHSA-x', 'title' => 't', 'severity' => 'high', 'affected' => '<5.21.6', 'link' => 'javascript:alert(1)']]],
            ['type' => 'plugin', 'package' => 'x', 'installed' => '1', 'target' => '2', 'level' => 'declared'],
        ]);

        self::assertCount(1, $decoded, 'unbekannter Typ wird übersprungen');
        self::assertSame('', $decoded[0]->advisories[0]->link);
        self::assertSame('fett', $decoded[0]->reasons[0]->text);
    }
}
