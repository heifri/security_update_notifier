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
            'advisories' => array_map(static fn (Advisory $a): array => ['id' => $a->id, 'title' => $a->title, 'severity' => $a->severity, 'affected' => $a->affectedVersions, 'link' => $a->link], $f->advisories),
        ], $findings);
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
            $level = Level::tryFrom((string) $item['level']);
            if (null === $level) {
                continue;
            }
            $reasons = [];
            foreach (is_array($item['reasons'] ?? null) ? $item['reasons'] : [] as $r) {
                if (is_array($r) && isset($r['version'], $r['level'], $r['text'])) {
                    $reasons[] = new Reason((string) $r['version'], Level::tryFrom((string) $r['level']) ?? Level::Suspected, (string) $r['text']);
                }
            }
            $advisories = [];
            foreach (is_array($item['advisories'] ?? null) ? $item['advisories'] : [] as $a) {
                if (is_array($a) && isset($a['id'])) {
                    $advisories[] = new Advisory((string) $a['id'], (string) ($a['title'] ?? ''), (string) ($a['severity'] ?? ''), (string) ($a['affected'] ?? ''), (string) ($a['link'] ?? ''));
                }
            }
            $findings[] = new Finding((string) $item['type'], (string) $item['package'], (string) $item['installed'], (string) $item['target'], $level, $reasons, $advisories);
        }

        return $findings;
    }
}
