<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

/**
 * Eine angebotene Update-Version mit ihrer Beschreibung (Changelog).
 */
final readonly class VersionInfo
{
    public function __construct(
        public string $version,
        public string $description,
    ) {}
}
