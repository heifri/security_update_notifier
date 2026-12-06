<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Tests\Domain;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SecurityUpdateNotifier\Domain\TextSanitizer;

final class TextSanitizerTest extends TestCase
{
    /**
     * @return iterable<string, array{string, string}>
     */
    public static function texts(): iterable
    {
        yield 'Umlaute und ß bleiben' => ['Größe ändern, Übersicht', 'Größe ändern, Übersicht'];
        yield 'deutsche Satzzeichen bleiben' => ['„Sicherheit“ – kurz…', '„Sicherheit“ – kurz…'];
        yield 'Latin-1 bleibt' => ['café © § ½', 'café © § ½'];
        yield 'Emoji weg' => ['🔒 Security', 'Security'];
        yield 'Richtungsumkehr weg' => ["harmlos\u{202E}txt.exe", 'harmlostxt.exe'];
        yield 'Nullbreite weg' => ["Sicher\u{200B}heit", 'Sicherheit'];
        yield 'weiches Trennzeichen weg' => ["Sicher\u{AD}heit", 'Sicherheit'];
        yield 'kyrillisches a weg' => ["p\u{0430}ypal", 'pypal'];
        yield 'Steuerzeichen werden Leerzeichen' => ["eins\tzwei\nvier\x07fünf", 'eins zwei vier fünf'];
        yield 'geschütztes Leerzeichen wird Leerzeichen' => ["10\u{A0}KB", '10 KB'];
        yield 'kaputtes UTF-8' => ["ok \xC3\x28 ok", 'ok ( ok'];
        yield 'leer' => ['', ''];
        yield 'Tags weg, Inhalt bleibt' => ['<b>fett</b> und <a href="x">Link</a>', 'fett und Link'];
        yield 'Script samt Inhalt weg' => ['vor<script>alert(1)</script>nach', 'vor nach'];
        yield 'kodierte Tags weg' => ['&lt;b&gt;fett&lt;/b&gt;', 'fett'];
        yield 'doppelt kodierte Tags weg' => ['&amp;lt;img src=x onerror=alert(1)&amp;gt;Text', 'Text'];
        yield 'XML-Kopf und Kommentar weg' => ['<?xml version="1.0"?><!-- c --><note>Hallo</note>', 'Hallo'];
        yield 'CDATA-Hülle weg' => ['<![CDATA[Inhalt]]>', 'Inhalt'];
        yield 'Vergleiche bleiben' => ['PHP < 8.3 und >= 5.21', 'PHP < 8.3 und >= 5.21'];
        yield 'Entitäten werden Zeichen' => ['Gr&ouml;&szlig;e &amp; mehr', 'Größe & mehr'];
    }

    #[DataProvider('texts')]
    public function testText(string $input, string $expected): void
    {
        self::assertSame($expected, TextSanitizer::text($input));
    }

    public function testIdentifier(): void
    {
        self::assertSame('2.0.0-dev-2025-01-07', TextSanitizer::identifier('2.0.0-dev-2025-01-07'));
        self::assertSame('yormscript', TextSanitizer::identifier("y\u{0444}orm<script>"), 'ф und Sonderzeichen fallen weg');
    }

    public function testUrl(): void
    {
        self::assertSame('https://github.com/advisories/GHSA-4f5f-j737-pm58', TextSanitizer::url('https://github.com/advisories/GHSA-4f5f-j737-pm58'));
        self::assertSame('', TextSanitizer::url('javascript:alert(1)'));
        self::assertSame('', TextSanitizer::url('http://example.org'));
        self::assertSame('', TextSanitizer::url("https://example.org/a b"));
    }
}
