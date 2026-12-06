<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

use RuntimeException;

/**
 * Liest die Antwort der Packagist-Advisory-API – nachsichtig, aber nicht blind.
 *
 * Unterscheidet zwei Fälle, die sonst gleich aussähen:
 * - „keine Advisories“: {"advisories": []} oder {"advisories": {"redaxo/source": []}}
 * - „Format unbekannt“: kein Schlüssel "advisories", falsche Typen, oder Einträge,
 *   von denen kein einziger einen Versionsbereich hat → RuntimeException
 */
final class AdvisoryParser
{
    /**
     * @return list<Advisory>
     * @throws RuntimeException wenn die Struktur nicht zu erkennen ist
     */
    public static function parse(mixed $data, string $package): array
    {
        if (!is_array($data) || !array_key_exists('advisories', $data) || !is_array($data['advisories'])) {
            throw new RuntimeException('Packagist-Antwort hat ein unbekanntes Format (Schlüssel „advisories“ fehlt).');
        }
        $list = $data['advisories'][$package] ?? [];
        if (!is_array($list)) {
            throw new RuntimeException('Packagist-Antwort hat ein unbekanntes Format (Advisory-Liste ist keine Liste).');
        }

        $advisories = [];
        foreach ($list as $item) {
            if (!is_array($item) || !isset($item['affectedVersions']) || !is_scalar($item['affectedVersions'])) {
                continue;
            }
            $advisories[] = self::advisory(
                (string) ($item['remoteId'] ?? $item['advisoryId'] ?? ''),
                (string) ($item['title'] ?? ''),
                (string) ($item['severity'] ?? ''),
                (string) $item['affectedVersions'],
                (string) ($item['link'] ?? ''),
            );
        }
        if ([] === $advisories && [] !== $list) {
            throw new RuntimeException('Packagist-Antwort hat ein unbekanntes Format (Einträge ohne Versionsbereich).');
        }

        return $advisories;
    }

    /**
     * Baut ein Advisory aus Rohwerten und bereinigt dabei alles, was später ausgegeben wird.
     * Wird auch beim Wiedereinlesen gespeicherter Daten benutzt (Absicherung in der Tiefe).
     */
    public static function advisory(string $id, string $title, string $severity, string $affected, string $link): Advisory
    {
        return new Advisory(
            TextSanitizer::identifier($id),
            TextSanitizer::text($title),
            TextSanitizer::identifier($severity),
            mb_substr($affected, 0, 500), // nur für den Versionsvergleich, wird nicht roh ausgegeben
            TextSanitizer::url($link),
        );
    }
}
