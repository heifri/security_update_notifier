<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

/**
 * Läuft die Prüfung regelmäßig von selbst?
 *
 * Beurteilt wird der letzte automatische Lauf (Cronjob-AddOn oder Konsole/System-Cron),
 * nicht ein Eintrag im Cronjob-AddOn: Einen System-Cron kann das AddOn nicht sehen, und ein
 * eingetragener Cronjob läuft nicht zwingend (z. B. Umgebung „Frontend“ ohne Besucher).
 * Klicks auf „Jetzt prüfen“ im Backend zählen nicht – sie sagen nichts über den Zeitplan.
 */
enum ScheduleHealth: string
{
    /** Bei täglicher Prüfung: ein Tag plus großzügiger Spielraum für Verzögerungen. */
    public const int STALE_AFTER_HOURS = 50;

    case Never = 'never';
    case Ok = 'ok';
    case Stale = 'stale';

    public static function of(?int $lastAutomaticRun, int $now): self
    {
        if (null === $lastAutomaticRun) {
            return self::Never;
        }

        return $now - $lastAutomaticRun > self::STALE_AFTER_HOURS * 3600 ? self::Stale : self::Ok;
    }
}
