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
     * @param list<string>  $warnings   alle Hinweise für die Anzeige (Fehler und Warnungen)
     * @param bool          $failed     Teilausfall oder gescheiterter Mailversand: Die Prüfung hat
     *                                  nicht vollständig funktioniert (für Cronjob-Status und Exit-Code)
     * @param bool          $skipped    nicht geprüft, weil gerade ein anderer Lauf aktiv ist
     */
    public function __construct(
        public array $findings = [],
        public array $open = [],
        public bool $due = false,
        public bool $sent = false,
        public array $recipients = [],
        public array $warnings = [],
        public ?string $error = null,
        public bool $failed = false,
        public bool $skipped = false,
    ) {}

    /** Hat die Prüfung vollständig funktioniert? (Warnungen wie ein Packagist-Ausfall zählen nicht.) */
    public function isSuccess(): bool
    {
        return null === $this->error && !$this->failed;
    }
}
