<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

use DateTimeImmutable;

/**
 * Entscheidet für einen Lauf, ob eine Sammel-E-Mail fällig ist.
 *
 * - Gemeldet werden alle offenen Befunde ab der Mindeststufe, die nicht ausgeschlossen sind.
 * - Fällig ist die Mail, sobald mindestens ein Befund laut NotificationPolicy fällig ist
 *   (neue Befunde immer sofort).
 * - Erledigte oder ausgeschlossene Befunde verschwinden aus dem Zustand.
 * - Verschärft sich ein bekannter Befund, gilt er wieder als neu – sonst bliebe das bei
 *   „einmalig“ ungemeldet. Verschärfung: höhere Stufe, neues Advisory zur selben Zielversion,
 *   höhere Schwere eines bekannten Advisories, oder die neueste Version ist jetzt auch betroffen.
 *   Eine Abschwächung oder eine bloß redaktionelle Änderung löst nichts aus.
 *
 * @phpstan-type StateEntry array{first: int, last: int|null, level?: string, advisories?: list<string>, severities?: array<string, int>, latest_affected?: bool}
 */
final class NotificationPlanner
{
    public function __construct(
        private readonly NotificationPolicy $policy,
        private readonly ExclusionList $exclusions,
        private readonly Level $minLevel,
    ) {}

    /**
     * @param list<Finding>                                    $findings
     * @param array<string, StateEntry> $state gespeicherter Zustand
     */
    public function plan(array $findings, array $state, DateTimeImmutable $now): Plan
    {
        $open = [];
        $newState = [];
        $due = false;

        foreach ($findings as $finding) {
            if (!$finding->level->isAtLeast($this->minLevel) || $this->exclusions->isExcluded($finding)) {
                continue;
            }
            $open[] = $finding;
            $key = $finding->key();
            $entry = $state[$key] ?? null;
            if (null !== $entry && self::escalated($entry, $finding)) {
                $entry = null;
            }
            $entry ??= ['first' => $now->getTimestamp(), 'last' => null];
            $entry['level'] = $finding->level->value;
            $entry['advisories'] = self::advisoryIds($finding);
            $entry['severities'] = self::severities($finding);
            $entry['latest_affected'] = $finding->latestAffected;
            $newState[$key] = $entry;

            $lastSent = null === $entry['last'] ? null : (new DateTimeImmutable())->setTimestamp($entry['last']);
            if ($this->policy->isDue($lastSent, $now)) {
                $due = true;
            }
        }

        return new Plan($open, $due, $newState, $now->getTimestamp());
    }

    /**
     * Ältere Zustände (vor 1.0.0-beta3) kennen Stufe und Advisories nicht – sie gelten als unverändert,
     * damit ein Update des AddOns keine Welle erneuter Meldungen auslöst.
     *
     * @param StateEntry $entry
     */
    private static function escalated(array $entry, Finding $finding): bool
    {
        $stored = Level::tryFrom($entry['level'] ?? '');
        if (null !== $stored && $finding->level->rank() > $stored->rank()) {
            return true;
        }
        if (isset($entry['advisories']) && [] !== array_diff(self::advisoryIds($finding), $entry['advisories'])) {
            return true;
        }
        foreach (self::severities($finding) as $id => $rank) {
            if (isset($entry['severities'][$id]) && $rank > $entry['severities'][$id]) {
                return true;
            }
        }

        return false === ($entry['latest_affected'] ?? null) && $finding->latestAffected;
    }

    /** @return array<string, int> Advisory-Kennung => Schwere-Rang */
    private static function severities(Finding $finding): array
    {
        $ranks = [];
        foreach ($finding->advisories as $advisory) {
            $ranks[$advisory->id] = max($ranks[$advisory->id] ?? 0, $advisory->severityRank());
        }
        ksort($ranks);

        return $ranks;
    }

    /** @return list<string> */
    private static function advisoryIds(Finding $finding): array
    {
        $ids = array_values(array_unique(array_map(static fn (Advisory $a): string => $a->id, $finding->advisories)));
        sort($ids);

        return $ids;
    }
}
