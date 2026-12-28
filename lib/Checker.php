<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier;

use DateTimeImmutable;
use rex_dir;
use rex_logger;
use rex_path;
use SecurityUpdateNotifier\Domain\Analyzer;
use SecurityUpdateNotifier\Domain\Candidate;
use SecurityUpdateNotifier\Domain\Detector;
use SecurityUpdateNotifier\Domain\ExclusionList;
use SecurityUpdateNotifier\Domain\FailureAlertPolicy;
use SecurityUpdateNotifier\Domain\Finding;
use SecurityUpdateNotifier\Domain\NotificationPlanner;
use SecurityUpdateNotifier\Domain\NotificationPolicy;
use SecurityUpdateNotifier\Domain\TextSanitizer;
use SecurityUpdateNotifier\Redaxo\AdvisorySource;
use SecurityUpdateNotifier\Redaxo\InstallerSource;
use SecurityUpdateNotifier\Redaxo\Mailer;
use SecurityUpdateNotifier\Redaxo\RecipientResolver;
use SecurityUpdateNotifier\Redaxo\Settings;
use SecurityUpdateNotifier\Redaxo\Versions;
use Throwable;

/**
 * Ein Prüflauf: Daten holen, einstufen, planen, ggf. Mail senden, Zustand speichern.
 * Cronjob, Konsole und Backend-Button rufen alle nur run() auf.
 *
 * Ausfälle:
 * - AddOn- und Core-Abfrage sind getrennt. Fällt eine aus, wird der Rest trotzdem gemeldet.
 * - Fallen beide aus, bricht der Lauf ab, ohne den Zustand zu ändern.
 * - Jeder (Teil-)Ausfall gilt als Fehler. Dauert er länger als FAILURE_ALERT_AFTER_DAYS,
 *   geht höchstens einmal am Tag eine Warn-Mail raus.
 * - Packagist ist nur Ergänzung: Ein Ausfall dort ist eine (gespeicherte) Warnung, kein Fehler.
 *   Dann gelten die zuletzt erfolgreich geholten Advisories weiter, sonst verschwänden Befunde,
 *   die nur auf einem Advisory beruhen, für die Dauer des Ausfalls.
 * - Es läuft immer nur ein Prüflauf gleichzeitig (Dateisperre). Ein zweiter wird übersprungen.
 * - Bricht ein Lauf hart ab (Speicher-/Zeitlimit), erkennt der nächste das an der Marke run_started
 *   und wertet es als Fehler – sonst bliebe ein dauerhaft abstürzender Lauf unbemerkt.
 */
final class Checker
{
    /** Ab so vielen Tagen ununterbrochener Fehler wird eine Warn-Mail verschickt. */
    private const int FAILURE_ALERT_AFTER_DAYS = 3;

    /**
     * Ein Lauf, der vor so vielen Minuten begonnen und nie geendet hat, gilt als abgebrochen
     * (z. B. Speicher- oder Zeitlimit von PHP – solche Fehler fängt kein try/catch).
     * Jüngere Marken können von einem gerade parallel laufenden Lauf stammen.
     */
    private const int STALE_RUN_MINUTES = 30;

    /** Herkunft eines Laufs – für die Anzeige, ob regelmäßig geprüft wird. */
    public const string SOURCE_CRONJOB = 'cronjob';
    public const string SOURCE_CONSOLE = 'console';
    public const string SOURCE_BACKEND = 'backend';

    public function __construct(
        private readonly Settings $settings = new Settings(),
        private readonly InstallerSource $installer = new InstallerSource(),
        private readonly AdvisorySource $advisorySource = new AdvisorySource(),
        private readonly RecipientResolver $recipientResolver = new RecipientResolver(),
        private readonly Mailer $mailer = new Mailer(),
    ) {}

    /**
     * @param bool $dryRun nichts senden, nichts speichern
     * @param bool   $force  Mail senden, auch wenn laut Erinnerungsregel nichts fällig ist
     * @param string $source woher der Lauf kommt (self::SOURCE_*); Cronjob und Konsole gelten als automatisch
     */
    public function run(bool $dryRun = false, bool $force = false, string $source = self::SOURCE_BACKEND): CheckResult
    {
        $lock = $this->acquireLock();
        if (false === $lock) {
            return new CheckResult(warnings: ['Eine Prüfung läuft bereits – dieser Lauf wurde übersprungen.'], skipped: true);
        }
        try {
            return $this->check($dryRun, $force, $source, null === $lock ? ['Sperrdatei nicht nutzbar – ohne Schutz gegen parallele Läufe geprüft.'] : []);
        } finally {
            if (is_resource($lock)) {
                flock($lock, LOCK_UN);
                fclose($lock);
            }
        }
    }

    /**
     * @param list<string> $warnings Hinweise, die schon vor dem Lauf feststehen
     */
    private function check(bool $dryRun, bool $force, string $source, array $warnings): CheckResult
    {
        $now = new DateTimeImmutable();
        $errors = [];
        if (!$dryRun) {
            $this->settings->setValue('last_check', $now->getTimestamp());
            $this->settings->setValue('last_source', $source);
            if (self::SOURCE_BACKEND !== $source) {
                $this->settings->setValue('last_automatic_check', $now->getTimestamp());
            }

            // Abgebrochenen Vorlauf erkennen, BEVOR dieser Lauf selbst abbrechen könnte.
            $started = $this->settings->timestamp('run_started');
            if (null !== $started && $started <= $now->getTimestamp() - self::STALE_RUN_MINUTES * 60) {
                $warnings = [...$warnings, ...$this->recordFailure('Der vorige Prüflauf wurde nicht beendet (z. B. Speicher- oder Zeitlimit von PHP überschritten).', $now)];
            }
            $this->settings->setValue('run_started', $now->getTimestamp());
        }

        // --- Quellen, getrennt abgefragt --------------------------------------
        $candidates = [];
        $core = null;
        try {
            $candidates = $this->installer->addonCandidates();
        } catch (Throwable $e) {
            $errors[] = 'AddOns: ' . TextSanitizer::text($e->getMessage());
            $this->log($e, $dryRun);
        }
        try {
            $core = $this->installer->coreCandidate();
        } catch (Throwable $e) {
            $errors[] = 'Core: ' . TextSanitizer::text($e->getMessage());
            $this->log($e, $dryRun);
        }

        if (2 === count($errors)) {
            if (!$dryRun) {
                $this->settings->setLastWarnings($warnings);
            }

            return $this->failed(implode(' | ', $errors), $now, $dryRun, $warnings);
        }

        $advisories = [];
        $advisoryError = null;
        if (null !== $core) {
            try {
                $advisories = $this->advisorySource->coreAdvisories();
                if ($this->advisorySource->skipped > 0) {
                    $warnings[] = sprintf('Packagist: %d Advisory-Einträge ohne erkennbaren Versionsbereich übersprungen.', $this->advisorySource->skipped);
                }
                if (!$dryRun) {
                    $this->settings->setCachedAdvisories($advisories, $now->getTimestamp());
                }
            } catch (Throwable $e) {
                $advisoryError = TextSanitizer::text($e->getMessage());
                $advisories = $this->settings->cachedAdvisories();
                $cachedAt = $this->settings->timestamp('advisories_cache_time');
                $warnings[] = 'Advisories (Packagist) nicht abrufbar: ' . $advisoryError
                    . (null !== $cachedAt ? ' – verwendet werden die zuletzt geholten vom ' . date('d.m.Y H:i', $cachedAt) . '.' : '');
            }
        }

        // --- Einstufen und planen ---------------------------------------------
        $analyzer = new Analyzer(new Detector(), Versions::comparator());
        $findings = [];
        foreach (null === $core ? $candidates : [$core, ...$candidates] as $candidate) {
            /** @var Candidate $candidate */
            $finding = $analyzer->analyze($candidate, Candidate::TYPE_CORE === $candidate->type ? $advisories : []);
            $warnings = [...$warnings, ...$analyzer->warnings()];
            if (null !== $finding) {
                $findings[] = $finding;
            }
        }

        $planner = new NotificationPlanner(
            new NotificationPolicy($this->settings->interval()),
            new ExclusionList($this->settings->exclusionKeys()),
            $this->settings->minLevel(),
        );
        $state = $this->settings->state();
        $kept = [];
        $missingType = null === $core ? Candidate::TYPE_CORE : Candidate::TYPE_ADDON;
        if ([] !== $errors) {
            // Teilausfall: Zustand der nicht abgefragten Hälfte behalten, sonst gälten deren Befunde als erledigt.
            $kept = array_filter($state, static fn (string $key): bool => str_starts_with($key, $missingType . ':'), ARRAY_FILTER_USE_KEY);
        }
        $plan = $planner->plan($findings, $state, $now);

        // --- Senden -------------------------------------------------------------
        $recipients = $this->recipientResolver->resolve($this->settings->recipientsMode());
        $sent = false;
        $mailFailed = false;
        $mailError = null;
        if ([] === $recipients) {
            $warnings[] = 'Keine Empfänger: weder Fehler-Adresse noch Admins mit E-Mail-Adresse.';
            // Nur ein Fehlschlag, wenn wirklich eine Meldung anstand, die niemanden erreicht.
            $mailFailed = !$dryRun && ($plan->due || $force) && [] !== $plan->open;
            if ($mailFailed) {
                $mailError = 'Keine Empfänger';
            }
        }

        if (!$dryRun && ($plan->due || $force) && [] !== $plan->open && [] !== $recipients) {
            try {
                $this->mailer->sendFindings($plan->open, $recipients);
                $sent = true;
            } catch (Throwable $e) {
                rex_logger::logException($e);
                $mailFailed = true;
                $mailError = TextSanitizer::text($e->getMessage());
                $warnings[] = $mailError;
            }
        }

        // --- Speichern ----------------------------------------------------------
        if (!$dryRun) {
            $this->settings->setState(array_merge($plan->stateAfter($sent), $kept));
            $previous = [];
            if ([] !== $errors) {
                // Teilausfall: Befunde der nicht abgefragten Hälfte aus dem letzten Lauf behalten.
                $previous = array_values(array_filter($this->settings->lastFindings(), static fn (Finding $f): bool => $f->type === $missingType));
            }
            $this->settings->setLastFindings([...$findings, ...$previous]);
            $this->settings->setValue('advisory_error', $advisoryError);
            // Versand getrennt von der Datenprüfung festhalten: „Prüfung erfolgreich“ heißt nicht „Meldung zugestellt“.
            if ($sent) {
                $this->settings->setValue('last_mail_sent', $now->getTimestamp());
                $this->settings->setValue('mail_error', null);
                $this->settings->setValue('mail_failed_at', null);
            } elseif ($mailFailed) {
                $this->settings->setValue('mail_error', $mailError);
                $this->settings->setValue('mail_failed_at', $now->getTimestamp());
            } elseif ([] === $plan->open) {
                // Nichts mehr offen: ein alter Versandfehler ist gegenstandslos.
                $this->settings->setValue('mail_error', null);
                $this->settings->setValue('mail_failed_at', null);
            }
            // Hinweise dauerhaft für die Übersicht – sonst sähe man sie bei Hintergrundläufen nie.
            // (Fehler stehen getrennt in last_error.)
            $this->settings->setLastWarnings($warnings);
            if ([] === $errors) {
                $this->settings->setValue('last_success', $now->getTimestamp());
                $this->settings->setValue('last_error', null);
                $this->settings->setValue('failing_since', null);
                $this->settings->setValue('failure_notified', null);
            } else {
                $warnings = [...$warnings, ...$this->recordFailure(implode(' | ', $errors), $now)];
            }
            $this->settings->setValue('run_started', null);
        }

        return new CheckResult($findings, $plan->open, $plan->due, $sent, $recipients, [...$errors, ...$warnings], failed: [] !== $errors || $mailFailed);
    }

    /**
     * Dateisperre gegen parallele Läufe (Cronjob, Konsole, Backend-Button).
     *
     * @return resource|false|null Sperre; false = ein anderer Lauf ist aktiv; null = Sperrdatei nicht
     *                             nutzbar (dann ohne Sperre weiter – lieber prüfen als gar nicht)
     */
    private function acquireLock(): mixed
    {
        $file = rex_path::addonData('security_update_notifier', 'run.lock');
        if (!rex_dir::create(dirname($file))) {
            return null;
        }
        $handle = @fopen($file, 'c');
        if (false === $handle) {
            return null;
        }
        if (!flock($handle, LOCK_EX | LOCK_NB, $wouldBlock)) {
            fclose($handle);

            // Nur „belegt“ heißt: anderer Lauf aktiv. Kann das Dateisystem gar nicht sperren
            // (manche Netzlaufwerke), wird ohne Sperre geprüft.
            return (bool) $wouldBlock ? false : null;
        }

        return $handle;
    }

    /**
     * @param list<string> $warnings
     */
    private function failed(string $error, DateTimeImmutable $now, bool $dryRun, array $warnings = []): CheckResult
    {
        $warnings = [...$warnings, ...($dryRun ? [] : $this->recordFailure($error, $now))];
        if (!$dryRun) {
            $this->settings->setValue('run_started', null);
        }

        return new CheckResult(warnings: $warnings, error: $error);
    }

    /**
     * Merkt sich den Fehler und verschickt bei einem Dauerausfall höchstens einmal am Tag eine Warn-Mail.
     *
     * @return list<string> Warnungen (z. B. Mailversand gescheitert)
     */
    private function recordFailure(string $error, DateTimeImmutable $now): array
    {
        $error = TextSanitizer::text($error); // kann Text des Webservice enthalten
        $this->settings->setValue('last_error', $error);

        $failingSince = $this->settings->timestamp('failing_since');
        if (null === $failingSince) {
            $failingSince = $now->getTimestamp();
            $this->settings->setValue('failing_since', $failingSince);
        }

        $policy = new FailureAlertPolicy(self::FAILURE_ALERT_AFTER_DAYS);
        if (!$policy->shouldAlert($failingSince, $this->settings->timestamp('failure_notified'), $now->getTimestamp())) {
            return [];
        }

        $recipients = $this->recipientResolver->resolve($this->settings->recipientsMode());
        if ([] === $recipients) {
            return [];
        }
        try {
            $this->mailer->sendFailure($error, $this->settings->timestamp('last_success'), $recipients);
            $this->settings->setValue('failure_notified', $now->getTimestamp());

            return [];
        } catch (Throwable $e) {
            rex_logger::logException($e);

            return [$e->getMessage()];
        }
    }

    private function log(Throwable $e, bool $dryRun): void
    {
        if (!$dryRun) {
            rex_logger::logException($e);
        }
    }
}
