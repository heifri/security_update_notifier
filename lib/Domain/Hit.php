<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

/**
 * Eine Fundstelle: welche Regel in welcher Zeile angeschlagen hat.
 */
final readonly class Hit
{
    public function __construct(
        public Level $level,
        public string $rule,
        public string $line,
    ) {}
}
