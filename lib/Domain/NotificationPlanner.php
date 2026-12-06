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
 * - Verschärft sich ein bekannter Befund (höhere Stufe oder ein neues Advisory zur selben
 *   Zielversion), gilt er wieder als neu – sonst bliebe das bei „einmalig“ ungemeldet.
 *   Eine Abschwächung löst nichts aus.
 *
 * @phpstan-type StateEntry array{first: int, last: int|null, level?: string, advisories?: list<string>}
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
        if (isset($entry['advisories'])) {
            return [] !== array_diff(self::advisoryIds($finding), $entry['advisories']);
        }

        return false;
    }

    /** @return list<string> */
    private static function advisoryIds(Finding $finding): array
    {
        $ids = array_values(array_unique(array_map(static fn (Advisory $a): string => $a->id, $finding->advisories)));
        sort($ids);

        return $ids;
    }
}
