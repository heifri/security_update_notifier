<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

/**
 * Eine Sicherheitsmeldung aus einer Advisory-Datenbank (z. B. Packagist/GitHub).
 */
final readonly class Advisory
{
    public function __construct(
        public string $id,
        public string $title,
        public string $severity,
        public string $affectedVersions,
        public string $link,
    ) {}

    /** Für die Sortierung: critical > high > medium/moderate > low > unbekannt. */
    public function severityRank(): int
    {
        return match (strtolower($this->severity)) {
            'critical' => 4,
            'high' => 3,
            'medium', 'moderate' => 2,
            'low' => 1,
            default => 0,
        };
    }
}
