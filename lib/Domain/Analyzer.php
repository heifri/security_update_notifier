<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

use Closure;

/**
 * Macht aus Update-Kandidaten (und Advisories) Befunde.
 * Wertet alle Versionen zwischen installierter und neuester Version aus.
 */
final class Analyzer
{
    private const int REASON_LENGTH = 160;

    private readonly VersionConstraint $constraint;

    /** @var list<string> Hinweise des letzten analyze()-Aufrufs (nicht auswertbare Texte, unbekannte Versionsbereiche) */
    private array $warnings = [];

    /**
     * @param Closure(string, string): int $compare Versionsvergleich, liefert <0, 0 oder >0
     */
    public function __construct(
        private readonly Detector $detector,
        private readonly Closure $compare,
    ) {
        $this->constraint = new VersionConstraint($compare);
    }

    /**
     * @param list<Advisory> $advisories werden gegen die installierte Version geprüft
     */
    public function analyze(Candidate $candidate, array $advisories = []): ?Finding
    {
        $this->warnings = [];
        $name = Candidate::TYPE_CORE === $candidate->type ? 'REDAXO' : $candidate->package;
        $newer = array_values(array_filter(
            $candidate->versions,
            fn (VersionInfo $v): bool => ($this->compare)($v->version, $candidate->installedVersion) > 0,
        ));
        usort($newer, fn (VersionInfo $a, VersionInfo $b): int => ($this->compare)($b->version, $a->version));

        $level = Level::None;
        $target = null;
        $reasons = [];
        foreach ($newer as $info) {
            $detection = $this->detector->detect($info->description);
            if ($detection->incomplete) {
                $this->warnings[] = sprintf('Changelog von %s %s nur teilweise auswertbar (zu lang oder fehlerhaft).', $name, $info->version);
            }
            if (Level::None === $detection->level) {
                continue;
            }
            $target ??= $info->version;
            if ($detection->level->rank() > $level->rank()) {
                $level = $detection->level;
            }
            $reasons[] = new Reason($info->version, $detection->level, self::describe($info->description, $detection->hits[0]->line ?? ''));
        }

        $latest = $newer[0]->version ?? $candidate->installedVersion;

        $matching = array_values(array_filter(
            $advisories,
            fn (Advisory $a): bool => $this->affects($a, $candidate->installedVersion, $name),
        ));
        // Schwerste zuerst; bei gleicher Schwere bleibt die Reihenfolge der Quelle (usort ist stabil).
        usort($matching, static fn (Advisory $a, Advisory $b): int => $b->severityRank() <=> $a->severityRank());
        $latestAffected = false;
        if ([] !== $matching) {
            $level = Level::Declared;
            // Ziel ist die neueste Version – nicht die kleinste, die das Advisory nicht mehr betrifft:
            // Ältere Stände werden meist nicht weitergepflegt und können andere, später behobene Fehler enthalten.
            $target ??= $latest;
            foreach ($matching as $advisory) {
                if ($this->constraint->matches($latest, $advisory->affectedVersions) || !VersionConstraint::isSupported($advisory->affectedVersions)) {
                    $latestAffected = true;
                    break;
                }
            }
        }

        if (null === $target || Level::None === $level) {
            return null;
        }

        return new Finding($candidate->type, $candidate->package, $candidate->installedVersion, $target, $level, $reasons, $matching, $latest, $latestAffected);
    }

    /** @return list<string> */
    public function warnings(): array
    {
        return $this->warnings;
    }

    /**
     * Trifft das Advisory auf die Version zu? Einen unbekannten Versionsbereich werten wir
     * vorsichtshalber als zutreffend – lieber ein Fehlalarm als ein verschwiegenes Advisory.
     */
    private function affects(Advisory $advisory, string $version, string $name): bool
    {
        if (!VersionConstraint::isSupported($advisory->affectedVersions)) {
            $this->warnings[] = sprintf('Advisory %s zu %s: Versionsbereich „%s“ nicht auswertbar – vorsichtshalber als zutreffend gewertet.', $advisory->id, $name, TextSanitizer::text($advisory->affectedVersions));

            return true;
        }

        return $this->constraint->matches($version, $advisory->affectedVersions);
    }

    /**
     * Macht aus der Fundstelle einen lesbaren Beleg. Ist sie nur eine Überschrift
     * wie "### Security", wird die erste inhaltliche Zeile darunter genommen.
     */
    private static function describe(string $description, string $hitLine): string
    {
        $text = self::clean($hitLine);

        if (1 === preg_match('/^\s*#{1,6}\s/u', $hitLine)) {
            // "### Sicherheit: Medien-Live-Suche maskiert alle Werte" -> Text nach dem Doppelpunkt
            if (1 === preg_match('/^(?:security|sicherheit)\s*:\s*(.+)$/iu', $text, $m)) {
                return self::shorten($m[1]);
            }
            // "### Security", "### Hardening / Aufräumen" -> erste Zeile darunter
            if (1 === preg_match('/^(?:security|sicherheit|hardening|härtung)\b/iu', $text)) {
                $next = self::firstContentLineAfter($description, $hitLine);
                if (null !== $next) {
                    return self::shorten($next);
                }
            }
        }

        return self::shorten($text);
    }

    private static function firstContentLineAfter(string $description, string $hitLine): ?string
    {
        $lines = preg_split('/\R/u', $description) ?: [];
        $index = array_search($hitLine, $lines, true);
        if (false === $index) {
            return null;
        }
        foreach (array_slice($lines, $index + 1) as $line) {
            if (1 === preg_match('/^\s*#{1,6}\s/u', $line)) {
                break; // nächster Abschnitt
            }
            $candidate = self::clean($line);
            if ('' !== $candidate && 1 !== preg_match('/^[-=]+$/u', $candidate)) {
                return $candidate;
            }
        }

        return null;
    }

    private static function clean(string $line): string
    {
        $line = TextSanitizer::text($line);                                           // Tags, Entitäten, Positivliste
        $line = (string) preg_replace('/\[([^\]]+)\]\([^)]*\)/u', '$1', $line); // [Text](URL) -> Text
        $line = (string) preg_replace('/^[\s#*\-•+>]+/u', '', $line);              // Überschrift, Aufzählung
        $line = (string) preg_replace('/^[^\p{L}\p{N}`(„"]+/u', '', $line);          // Restzeichen am Anfang
        $line = str_replace(['**', '`'], '', $line);

        return trim((string) preg_replace('/ {2,}/', ' ', $line));
    }

    private static function shorten(string $line): string
    {
        return mb_strlen($line) > self::REASON_LENGTH ? mb_substr($line, 0, self::REASON_LENGTH - 1) . '…' : $line;
    }
}
