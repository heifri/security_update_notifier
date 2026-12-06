<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Redaxo;

use rex;
use rex_sql;

/**
 * Ermittelt die Empfänger: Fehler-Adresse aus „System“ und/oder aktive Admins mit E-Mail.
 * Ergibt die Auswahl niemanden, wird auf die jeweils andere Quelle ausgewichen.
 */
final class RecipientResolver
{
    /**
     * @return list<string>
     */
    public function resolve(string $mode): array
    {
        $errorEmail = self::valid([(string) rex::getErrorEmail()]);
        $admins = self::valid($this->adminEmails());

        $recipients = match ($mode) {
            Settings::RECIPIENTS_ADMINS => $admins ?: $errorEmail,
            Settings::RECIPIENTS_BOTH => array_merge($errorEmail, $admins),
            default => $errorEmail ?: $admins,
        };

        return array_values(array_unique($recipients));
    }

    /**
     * @return list<string>
     */
    private function adminEmails(): array
    {
        $sql = rex_sql::factory();
        $rows = $sql->getArray('SELECT email FROM ' . rex::getTable('user') . ' WHERE admin = 1 AND status = 1 AND email <> \'\'');

        return array_map(static fn (array $row): string => (string) $row['email'], $rows);
    }

    /**
     * @param list<string> $emails
     * @return list<string>
     */
    private static function valid(array $emails): array
    {
        return array_values(array_filter(array_map('trim', $emails), static fn (string $e): bool => false !== filter_var($e, FILTER_VALIDATE_EMAIL)));
    }
}
