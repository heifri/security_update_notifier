<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

use Closure;

/**
 * Prüft Versionsbereiche im Composer-Stil, wie sie Advisory-Datenbanken liefern:
 * "<=5.21.1", ">=5.18.2,<5.21.1", "<5.0|>=6.0,<6.1".
 * "|" bedeutet ODER, "," oder Leerzeichen bedeuten UND.
 *
 * Andere Composer-Schreibweisen (^1.2, ~1.2, 1.2.*, 1.0 - 2.0) liefert Packagist nicht;
 * isSupported() erkennt sie, damit der Aufrufer sie vorsichtshalber als zutreffend werten kann.
 */
final class VersionConstraint
{
    /**
     * @param Closure(string, string): int $compare liefert <0, 0 oder >0
     */
    public function __construct(
        private readonly Closure $compare,
    ) {}

    public function matches(string $version, string $constraint): bool
    {
        foreach (explode('|', $constraint) as $alternative) {
            $parts = preg_split('/[\s,]+/', trim($alternative), -1, PREG_SPLIT_NO_EMPTY) ?: [];
            if ([] === $parts) {
                continue;
            }
            $all = true;
            foreach ($parts as $part) {
                if (!$this->matchesPart($version, $part)) {
                    $all = false;
                    break;
                }
            }
            if ($all) {
                return true;
            }
        }

        return false;
    }

    /** Versteht der Parser den Ausdruck vollständig? */
    public static function isSupported(string $constraint): bool
    {
        if ('' === trim($constraint)) {
            return false;
        }
        foreach (explode('|', $constraint) as $alternative) {
            $parts = preg_split('/[\s,]+/', trim($alternative), -1, PREG_SPLIT_NO_EMPTY) ?: [];
            if ([] === $parts) {
                return false;
            }
            foreach ($parts as $part) {
                // Ziffernfolge mit Punkten, optional -Zusatz (beta1, RC2) – keine Platzhalter wie 5.18.x oder 5.*
                if (1 !== preg_match('/^(>=|<=|!=|==|=|>|<)?v?\d+(\.\d+)*([-+][A-Za-z0-9.]+)?$/', $part)) {
                    return false;
                }
            }
        }

        return true;
    }

    private function matchesPart(string $version, string $part): bool
    {
        if (1 !== preg_match('/^(>=|<=|!=|==|=|>|<)?\s*v?(.+)$/', $part, $m)) {
            return false;
        }
        $cmp = ($this->compare)($version, $m[2]);

        return match ($m[1]) {
            '>=' => $cmp >= 0,
            '<=' => $cmp <= 0,
            '>' => $cmp > 0,
            '<' => $cmp < 0,
            '!=' => 0 !== $cmp,
            default => 0 === $cmp,
        };
    }
}
