<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

/**
 * Wie oft an einen noch offenen Befund erinnert wird.
 */
enum Interval: string
{
    case Once = 'once';
    case Daily = 'daily';
    case Weekly = 'weekly';
}
