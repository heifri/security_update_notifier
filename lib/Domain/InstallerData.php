<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

use RuntimeException;

/**
 * Liest die Rohdaten des REDAXO-Installers – bewusst nachsichtig.
 *
 * Verlangt wird nur, was die Prüfung wirklich braucht: Pakete mit Versionen,
 * die eine Versionsnummer haben. Zusätzliche, fehlende oder anders typisierte
 * Nebenfelder sind kein Fehler. Ein Fehler wird nur gemeldet, wenn die Daten
 * offensichtlich unbrauchbar sind – sonst sähe ein Formatwechsel aus wie
 * „alles aktuell“.
 */
final class InstallerData
{
    /**
     * Plausibilitätsprüfung der vollständigen Paketliste (packages/).
     * Gefordert: mindestens ein Paket mit mindestens einer Version mit Versionsnummer.
     *
     * @throws RuntimeException wenn die Liste offensichtlich unbrauchbar ist
     */
    public static function assertPlausiblePackageList(mixed $packages): void
    {
        if (!is_array($packages) || [] === $packages) {
            throw new RuntimeException('Installer lieferte keine Paketliste (leer oder unbekanntes Format).');
        }
        foreach ($packages as $package) {
            if (is_array($package) && [] !== self::versions($package['files'] ?? null)) {
                return;
            }
        }

        throw new RuntimeException('Installer-Paketliste enthält keine erkennbaren Versionen – Format geändert?');
    }

    /**
     * Versionen aus einer Dateiliste. Einträge ohne Versionsnummer werden übersprungen.
     *
     * @return list<VersionInfo>
     */
    public static function versions(mixed $files): array
    {
        $versions = [];
        foreach (is_array($files) ? $files : [] as $file) {
            $version = is_array($file) ? ($file['version'] ?? null) : null;
            // Versionsnummern nur aus A–Z a–z 0–9 . _ + -  (die Beschreibung bleibt roh für den Detector;
            // bereinigt wird erst, was ausgegeben wird)
            $version = is_scalar($version) ? TextSanitizer::identifier(trim((string) $version)) : '';
            if ('' === $version) {
                continue;
            }
            $description = $file['description'] ?? '';
            $versions[] = new VersionInfo($version, self::description(is_scalar($description) ? (string) $description : ''));
        }

        return $versions;
    }

    /**
     * Wie versions(), meldet aber einen Fehler, wenn es Einträge gibt, aber keiner
     * eine Versionsnummer hat (dann hat sich das Format geändert).
     *
     * @return list<VersionInfo>
     * @throws RuntimeException
     */
    public static function versionsStrict(mixed $files, string $what): array
    {
        if (null !== $files && '' !== $files && !is_array($files)) {
            throw new RuntimeException($what . ': unerwarteter Datentyp für die Versionsliste – Format geändert?');
        }
        $versions = self::versions($files);
        if ([] === $versions && is_array($files) && [] !== $files) {
            throw new RuntimeException($what . ': Versionen ohne erkennbare Versionsnummer – Format geändert?');
        }

        return $versions;
    }

    /**
     * Beschreibung so früh wie möglich begrenzen und reparieren, damit jeder spätere
     * Verarbeitungsschritt (nicht nur der Detector) mit einem beherrschbaren Text arbeitet.
     * Ein abgeschnittener Text wird vom Detector als „nur teilweise auswertbar“ gemeldet.
     */
    private static function description(string $text): string
    {
        $text = Detector::scrub($text);
        // Etwas mehr als erlaubt behalten (ein UTF-8-Zeichen), damit der Detector das Kürzen bemerkt.
        if (strlen($text) > Detector::MAX_DESCRIPTION_BYTES + 4) {
            $text = mb_strcut($text, 0, Detector::MAX_DESCRIPTION_BYTES + 4, 'UTF-8');
        }

        return $text;
    }
}
