<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

use DateTimeImmutable;

/**
 * Entscheidet, ob ein Befund (erneut) gemeldet wird.
 * Reines PHP ohne REDAXO-Abhängigkeit.
 */
final class NotificationPolicy
{
    public function __construct(
        private readonly Interval $interval,
    ) {}

    public function isDue(?DateTimeImmutable $lastSent, DateTimeImmutable $now): bool
    {
        if (null === $lastSent) {
            return true; // neuer Befund: sofort melden
        }

        // Eine Stunde Toleranz, weil Cronjobs nie auf die Minute genau laufen.
        return match ($this->interval) {
            Interval::Once => false,
            Interval::Daily => $lastSent <= $now->modify('-23 hours'),
            Interval::Weekly => $lastSent <= $now->modify('-6 days -23 hours'),
        };
    }
}
