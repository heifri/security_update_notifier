<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

/**
 * Ergebnis der Einstufung einer Versionsbeschreibung.
 */
final readonly class Detection
{
    /**
     * @param list<Hit> $hits
     */
    public function __construct(
        public Level $level,
        public array $hits,
    ) {}
}
