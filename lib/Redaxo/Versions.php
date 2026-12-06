<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Redaxo;

use Closure;
use rex_version;

/**
 * Versionsvergleich nach REDAXO-Regeln für die Fachlogik.
 */
final class Versions
{
    /**
     * @return Closure(string, string): int
     */
    public static function comparator(): Closure
    {
        return static function (string $a, string $b): int {
            if (rex_version::compare($a, $b, '<')) {
                return -1;
            }

            return rex_version::compare($a, $b, '>') ? 1 : 0;
        };
    }
}
