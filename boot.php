<?php

declare(strict_types=1);

/**
 * Läuft bei jedem Seitenaufruf – bewusst schlank halten.
 */

if (rex_addon::get('cronjob')->isAvailable()) {
    rex_cronjob_manager::registerType(SecurityUpdateNotifier\Cronjob::class);
}
