<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

/**
 * Wandelt Befunde in einfache Arrays (zum Speichern in rex_config) und zurück.
 * Beim Einlesen nachsichtig: Unvollständige Einträge werden übersprungen.
 */
final class FindingCodec
{
    /**
     * @param list<Finding> $findings
     * @return list<array<string, mixed>>
     */
    public static function encode(array $findings): array
    {
        return array_map(static fn (Finding $f): array => [
            'type' => $f->type,
            'package' => $f->package,
            'installed' => $f->installedVersion,
            'target' => $f->targetVersion,
            'level' => $f->level->value,
            'reasons' => array_map(static fn (Reason $r): array => ['version' => $r->version, 'level' => $r->level->value, 'text' => $r->text], $f->reasons),
            'advisories' => self::encodeAdvisories($f->advisories),
            'latest' => $f->latestVersion,
            'latest_affected' => $f->latestAffected,
        ], $findings);
    }

    /**
     * @param list<Advisory> $advisories
     * @return list<array<string, string>>
     */
    public static function encodeAdvisories(array $advisories): array
    {
        return array_map(static fn (Advisory $a): array => ['id' => $a->id, 'title' => $a->title, 'severity' => $a->severity, 'affected' => $a->affectedVersions, 'link' => $a->link], $advisories);
    }

    /**
     * Gespeicherte Advisories wieder einlesen – mit derselben Bereinigung wie beim ersten Einlesen.
     *
     * @return list<Advisory>
     */
    public static function decodeAdvisories(mixed $data): array
    {
        $advisories = [];
        foreach (is_array($data) ? $data : [] as $a) {
            if (is_array($a) && isset($a['id'])) {
                $advisories[] = AdvisoryParser::advisory(self::str($a['id']), self::str($a['title'] ?? ''), self::str($a['severity'] ?? ''), self::str($a['affected'] ?? ''), self::str($a['link'] ?? ''));
            }
        }

        return $advisories;
    }

    private static function str(mixed $value): string
    {
        return is_scalar($value) ? (string) $value : '';
    }

    /**
     * @return list<Finding>
     */
    public static function decode(mixed $data): array
    {
        $findings = [];
        foreach (is_array($data) ? $data : [] as $item) {
            if (!is_array($item) || !isset($item['type'], $item['package'], $item['installed'], $item['target'], $item['level'])) {
                continue;
            }
            $level = Level::tryFrom(self::str($item['level']));
            $type = self::str($item['type']);
            if (null === $level || !in_array($type, [Candidate::TYPE_CORE, Candidate::TYPE_ADDON], true)) {
                continue;
            }
            $reasons = [];
            foreach (is_array($item['reasons'] ?? null) ? $item['reasons'] : [] as $r) {
                if (is_array($r) && isset($r['version'], $r['level'], $r['text'])) {
                    $reasons[] = new Reason(TextSanitizer::identifier(self::str($r['version'])), Level::tryFrom(self::str($r['level'])) ?? Level::Suspected, TextSanitizer::text(self::str($r['text'])));
                }
            }
            $findings[] = new Finding(
                $type,
                TextSanitizer::identifier(self::str($item['package'])),
                TextSanitizer::identifier(self::str($item['installed'])),
                TextSanitizer::identifier(self::str($item['target'])),
                $level,
                $reasons,
                self::decodeAdvisories($item['advisories'] ?? null),
                TextSanitizer::identifier(self::str($item['latest'] ?? '')),
                true === ($item['latest_affected'] ?? false),
            );
        }

        return $findings;
    }
}
