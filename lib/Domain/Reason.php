<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

/**
 * Beleg für einen Befund: welche Version, welche Stufe, was im Changelog steht.
 */
final readonly class Reason
{
    public function __construct(
        public string $version,
        public Level $level,
        public string $text,
    ) {}
}
