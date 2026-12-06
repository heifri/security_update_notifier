<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

/**
 * Bereinigt Texte von außen (Changelogs, Advisories), bevor sie in E-Mail, Backend
 * oder Speicher landen.
 *
 * 1. HTML/XML-Tags fallen weg – auch kodierte (&lt;b&gt;) und doppelt kodierte. Inhalte von
 *    <script>/<style> fallen mit weg. Vergleiche wie "PHP < 8.3" bleiben erhalten.
 * 2. Positivliste der Zeichen:
 * Erlaubt: druckbares ASCII, der druckbare Teil von ISO 8859-1 und wenige Satzzeichen
 * aus Windows-1252, ohne die deutsche Changelogs verstümmelt würden (– — „ “ ” ‚ ‘ ’ … • €).
 * Alles andere wird entfernt: Steuerzeichen, Richtungs- und Nullbreiten-Zeichen, Emojis,
 * andere Schriften (verwechselbare Buchstaben), weiches Trennzeichen.
 */
final class TextSanitizer
{
    private const string ALLOWED = '\x{20}-\x{7E}\x{A1}-\x{AC}\x{AE}-\x{FF}–—„“”‚‘’…•€';

    public static function text(string $text): string
    {
        // Kaputtes UTF-8 reparieren (ungültige Bytes fallen ersatzlos weg), sonst scheitert jede Regex.
        $previous = mb_substitute_character();
        mb_substitute_character('none');
        $text = (string) mb_convert_encoding($text, 'UTF-8', 'UTF-8');
        mb_substitute_character($previous);

        $text = self::stripMarkup($text);
        // Jede Art von Leer- und Steuerzeichen wird ein einfaches Leerzeichen.
        $text = (string) preg_replace('/[\p{Z}\p{Cc}]+/u', ' ', $text);
        $text = (string) preg_replace('/[^' . self::ALLOWED . ']/u', '', $text);

        return trim((string) preg_replace('/ {2,}/', ' ', $text));
    }

    /**
     * Entitäten dekodieren und Tags entfernen, bis sich nichts mehr ändert
     * (höchstens fünf Runden – mehr Verschachtelung ist kein echter Changelog).
     */
    private static function stripMarkup(string $text): string
    {
        for ($i = 0; $i < 5; ++$i) {
            $before = $text;
            $text = html_entity_decode($text, ENT_QUOTES | ENT_HTML5, 'UTF-8');
            $text = (string) preg_replace('~<(script|style)\b[^>]*>.*?</\1\s*>~isu', ' ', $text);
            $text = (string) preg_replace('~<!--.*?-->|<!\[CDATA\[|\]\]>~su', ' ', $text);
            // Tag = "<" gefolgt von Buchstabe, "/", "!" oder "?" – so bleibt "PHP < 8.3" stehen
            $text = (string) preg_replace('~</?[A-Za-z!?][^<>]*>~u', ' ', $text);
            if ($text === $before) {
                break;
            }
        }

        return $text;
    }

    /** Für Paketnamen und Versionsnummern: nur A–Z a–z 0–9 . _ + - */
    public static function identifier(string $value): string
    {
        return (string) preg_replace('/[^A-Za-z0-9._+-]/', '', $value);
    }

    /** Nur https-Links ohne Leer- oder Steuerzeichen, sonst leer. */
    public static function url(string $url): string
    {
        return 1 === preg_match('~^https://[A-Za-z0-9.-]+(/[\x21-\x7E]*)?$~', $url) ? $url : '';
    }
}
