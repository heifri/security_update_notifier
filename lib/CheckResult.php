<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier;

use SecurityUpdateNotifier\Domain\Finding;

/**
 * Ergebnis eines Prüflaufs, für Konsole, Cronjob und Backend.
 */
final readonly class CheckResult
{
    /**
     * @param list<Finding> $findings   alle Befunde (auch ausgeschlossene und unter der Mindeststufe)
     * @param list<Finding> $open       davon offen und zu melden
     * @param list<string>  $recipients
     * @param list<string>  $warnings
     */
    public function __construct(
        public array $findings = [],
        public array $open = [],
        public bool $due = false,
        public bool $sent = false,
        public array $recipients = [],
        public array $warnings = [],
        public ?string $error = null,
    ) {}
}
