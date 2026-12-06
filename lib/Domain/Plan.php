<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

/**
 * Ergebnis der Planung eines Laufs: was offen ist, ob gemeldet werden soll,
 * und wie der gespeicherte Zustand danach aussieht.
 */
final readonly class Plan
{
    /**
     * @param list<Finding>                                    $open  offene, nicht ausgeschlossene Befunde ab Mindeststufe
     * @param array<string, array{first: int, last: int|null, level?: string, advisories?: list<string>, severities?: array<string, int>, latest_affected?: bool}> $state Zustand vor dem Versand
     */
    public function __construct(
        public array $open,
        public bool $due,
        private array $state,
        private int $now,
    ) {}

    /**
     * Zustand zum Speichern nach dem Lauf.
     *
     * @return array<string, array{first: int, last: int|null, level?: string, advisories?: list<string>, severities?: array<string, int>, latest_affected?: bool}>
     */
    public function stateAfter(bool $sent): array
    {
        if (!$sent) {
            return $this->state;
        }
        $state = $this->state;
        foreach ($state as $key => $entry) {
            $state[$key]['last'] = $this->now;
        }

        return $state;
    }
}
