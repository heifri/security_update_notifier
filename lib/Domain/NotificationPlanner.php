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
     * @param array<string, array{first: int, last: int|null}> $state    gespeicherter Zustand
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
            $entry = $state[$key] ?? ['first' => $now->getTimestamp(), 'last' => null];
            $newState[$key] = $entry;

            $lastSent = null === $entry['last'] ? null : (new DateTimeImmutable())->setTimestamp($entry['last']);
            if ($this->policy->isDue($lastSent, $now)) {
                $due = true;
            }
        }

        return new Plan($open, $due, $newState, $now->getTimestamp());
    }
}
