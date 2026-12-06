<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

/**
 * Wie sicher ein Befund belegt ist.
 */
enum Level: string
{
    /** Vom Autor ausdrücklich als Sicherheitsfix gekennzeichnet. */
    case Declared = 'declared';

    /** Fix einer Lückenart (CSRF, XSS …) oder Härtung, aber nicht als Sicherheitsfix benannt. */
    case Suspected = 'suspected';

    /** Kein Hinweis auf einen Sicherheitsfix. */
    case None = 'none';

    public function rank(): int
    {
        return match ($this) {
            self::Declared => 2,
            self::Suspected => 1,
            self::None => 0,
        };
    }

    public function isAtLeast(self $other): bool
    {
        return $this->rank() >= $other->rank();
    }
}
