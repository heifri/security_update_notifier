<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

/**
 * Wann bei einer fehlschlagenden Prüfung eine Warn-Mail fällig ist:
 * nach mehr als $days Tagen ununterbrochener Fehler, höchstens einmal am Tag.
 */
final class FailureAlertPolicy
{
    public function __construct(
        private readonly int $days = 3,
    ) {}

    public function shouldAlert(int $failingSince, ?int $lastAlert, int $now): bool
    {
        $longFailing = $failingSince <= $now - $this->days * 86400;
        $notToday = null === $lastAlert || $lastAlert <= $now - 23 * 3600;

        return $longFailing && $notToday;
    }
}
