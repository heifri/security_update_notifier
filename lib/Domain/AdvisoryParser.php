<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

use RuntimeException;

/**
 * Liest die Antwort der Packagist-Advisory-API – nachsichtig, aber nicht blind.
 *
 * Unterscheidet zwei Fälle, die sonst gleich aussähen:
 * - „keine Advisories“: {"advisories": []} oder {"advisories": {"redaxo/source": []}}
 * - „Format unbekannt“: kein Schlüssel "advisories", falsche Typen (auch ein vorhandener
 *   Paketschlüssel mit null), oder Einträge, von denen kein einziger einen Versionsbereich
 *   hat → RuntimeException
 * Einzelne unbrauchbare Einträge neben brauchbaren werden übersprungen und gezählt ($skipped),
 * damit der Aufrufer darauf hinweisen kann.
 */
final class AdvisoryParser
{
    /** Länger ist kein realistischer Versionsbereich (heute: unter 100 Zeichen). */
    private const int MAX_CONSTRAINT_LENGTH = 500;

    /** Platzhalter für einen überlangen Bereich; VersionConstraint::isSupported() lehnt ihn ab. */
    public const string TOO_LONG = '(zu lang)';

    /**
     * @param-out int $skipped Zahl der übersprungenen, unbrauchbaren Einträge
     * @return list<Advisory>
     * @throws RuntimeException wenn die Struktur nicht zu erkennen ist
     */
    public static function parse(mixed $data, string $package, ?int &$skipped = null): array
    {
        $skipped = 0;
        if (!is_array($data) || !array_key_exists('advisories', $data) || !is_array($data['advisories'])) {
            throw new RuntimeException('Packagist-Antwort hat ein unbekanntes Format (Schlüssel „advisories“ fehlt).');
        }
        $list = array_key_exists($package, $data['advisories']) ? $data['advisories'][$package] : [];
        if (!is_array($list)) {
            throw new RuntimeException('Packagist-Antwort hat ein unbekanntes Format (Advisory-Liste ist keine Liste).');
        }

        $advisories = [];
        foreach ($list as $item) {
            if (!is_array($item) || !isset($item['affectedVersions']) || !is_scalar($item['affectedVersions'])) {
                ++$skipped;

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
            // Nur für den Versionsvergleich. Nicht abschneiden – ein gekürzter Bereich könnte gültig
            // aussehen und falsch ausgewertet werden. Ein überlanger gilt als nicht auswertbar.
            strlen($affected) > self::MAX_CONSTRAINT_LENGTH ? self::TOO_LONG : $affected,
            TextSanitizer::url($link),
        );
    }
}
