<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

/**
 * Ein installiertes Paket (Core oder AddOn), für das neuere Versionen angeboten werden.
 */
final readonly class Candidate
{
    public const string TYPE_CORE = 'core';
    public const string TYPE_ADDON = 'addon';

    /**
     * @param list<VersionInfo> $versions angebotene Versionen (Reihenfolge egal)
     */
    public function __construct(
        public string $type,
        public string $package,
        public string $installedVersion,
        public array $versions,
    ) {}
}
