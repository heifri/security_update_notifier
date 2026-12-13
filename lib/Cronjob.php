<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier;

use rex_cronjob;
use rex_i18n;

/**
 * Cronjob-Typ für das Cronjob-AddOn: führt einen normalen Prüflauf aus.
 * Wie oft geprüft wird, legt der Cronjob fest (empfohlen: täglich);
 * wie oft erinnert wird, die Einstellung im AddOn.
 */
final class Cronjob extends rex_cronjob
{
    public function execute(): bool
    {
        $result = (new Checker())->run(source: Checker::SOURCE_CRONJOB);

        if ($result->skipped) {
            $this->setMessage(implode(' | ', $result->warnings));

            return true;
        }

        if (null !== $result->error) {
            $this->setMessage($result->error);

            return false;
        }

        $message = rex_i18n::msg('security_update_notifier_cronjob_result', (string) count($result->open), $result->sent ? rex_i18n::msg('security_update_notifier_yes') : rex_i18n::msg('security_update_notifier_no'));
        if ([] !== $result->warnings) {
            $message .= ' | ' . implode(' | ', $result->warnings);
        }
        $this->setMessage($message);

        // Teilausfall oder gescheiterter Mailversand: als Fehlschlag protokollieren, damit es im
        // Cronjob-Log auffällt. Reine Warnungen (z. B. Packagist nicht erreichbar) gelten als Erfolg.
        return $result->isSuccess();
    }

    public function getTypeName(): string
    {
        return rex_i18n::msg('security_update_notifier_cronjob_name');
    }
}
