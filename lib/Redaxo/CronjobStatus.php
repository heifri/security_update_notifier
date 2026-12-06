<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Redaxo;

use rex;
use rex_addon;
use rex_sql;
use SecurityUpdateNotifier\Cronjob;
use Throwable;

/**
 * Prüft, ob ein aktiver Cronjob unseres Typs eingerichtet ist (nur lesend).
 */
final class CronjobStatus
{
    /**
     * @return bool|null null, wenn das Cronjob-AddOn nicht verfügbar ist
     */
    public static function isScheduled(): ?bool
    {
        if (!rex_addon::get('cronjob')->isAvailable()) {
            return null;
        }
        try {
            $sql = rex_sql::factory();
            $sql->setQuery('SELECT COUNT(*) AS n FROM ' . rex::getTable('cronjob') . ' WHERE `type` = ? AND `status` = 1', [Cronjob::class]);

            return (int) $sql->getValue('n') > 0;
        } catch (Throwable) {
            return null;
        }
    }
}
