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
     * @param bool      $incomplete true, wenn Teile des Textes nicht ausgewertet werden konnten
     *                              (zu lang, PCRE-Fehler) – „kein Befund“ ist dann nicht verlässlich
     */
    public function __construct(
        public Level $level,
        public array $hits,
        public bool $incomplete = false,
    ) {}
}
