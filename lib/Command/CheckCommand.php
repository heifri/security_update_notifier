<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Command;

use rex_console_command;
use SecurityUpdateNotifier\Checker;
use SecurityUpdateNotifier\Domain\Advisory;
use SecurityUpdateNotifier\Domain\Reason;
use Symfony\Component\Console\Formatter\OutputFormatter;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * php redaxo/bin/console security_update_notifier:check [--dry-run] [--force] [--only-errors]
 * Geeignet für einen System-Cron, unabhängig vom Cronjob-AddOn.
 *
 * --only-errors: Ausgabe nur, wenn die Prüfung nicht vollständig funktioniert hat. Viele Cron-Dienste
 * mailen jede Ausgabe – so wird daraus ein zweiter Alarmweg, der auch dann greift, wenn der
 * Mailversand von REDAXO selbst ausfällt. (PHP-Fehler, bei denen REDAXO gar nicht startet,
 * erscheinen unabhängig davon in der Ausgabe.)
 */
final class CheckCommand extends rex_console_command
{
    protected function configure(): void
    {
        $this
            ->setDescription('Prüft installierte AddOns und den Core auf Updates mit Sicherheitsfixes')
            ->addOption('dry-run', null, InputOption::VALUE_NONE, 'Nur anzeigen: keine E-Mail, nichts speichern')
            ->addOption('force', null, InputOption::VALUE_NONE, 'E-Mail senden, auch wenn laut Erinnerungsregel nichts fällig ist')
            ->addOption('only-errors', null, InputOption::VALUE_NONE, 'Nur bei Fehlern etwas ausgeben (für die Mail-Funktion eines System-Crons)');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = $this->getStyle($input, $output);
        $dryRun = (bool) $input->getOption('dry-run');
        $result = (new Checker())->run($dryRun, (bool) $input->getOption('force'), Checker::SOURCE_CONSOLE);

        // Alle Texte maskieren: Symfony deutet sonst <fg=…>-Auszeichnungen in Fremdtexten als Formatierung.
        $e = static fn (string $text): string => OutputFormatter::escape($text);

        if ((bool) $input->getOption('only-errors')) {
            if ($result->skipped || $result->isSuccess()) {
                return 0; // stumm: nichts zu melden (Befunde meldet das AddOn selbst per E-Mail)
            }
            // Bewusst schlichter Text: landet meist in einer Mail des Cron-Dienstes.
            $output->writeln('security_update_notifier: Prüfung nicht vollständig.');
            foreach (null !== $result->error ? [$result->error, ...$result->warnings] : $result->warnings as $line) {
                $output->writeln('- ' . $e($line));
            }

            return 1;
        }

        if (null !== $result->error) {
            $io->error($e($result->error));

            return 1;
        }
        if ($result->skipped) {
            foreach ($result->warnings as $warning) {
                $io->note($e($warning));
            }

            return 0;
        }

        $rows = [];
        foreach ($result->findings as $finding) {
            $rows[] = [
                $e($finding->key()),
                $e($finding->installedVersion . ' → ' . $finding->targetVersion . (null !== $finding->newerThanTarget() ? ' (neueste: ' . $finding->newerThanTarget() . ')' : '') . ($finding->latestAffected ? ' – neueste noch betroffen' : '')),
                $finding->level->value,
                in_array($finding, $result->open, true) ? 'ja' : 'nein (ausgeschlossen/unter Mindeststufe)',
            ];
        }
        if ([] === $rows) {
            $io->success('Keine Updates mit Sicherheitsbezug.');
        } else {
            $io->table(['Befund', 'Version', 'Stufe', 'gemeldet'], $rows);
        }

        foreach ($result->findings as $finding) {
            $io->section($e($finding->key()));
            $io->listing(array_merge(array_map(
                static fn (Reason $r): string => $e($r->version . ' (' . $r->level->value . '): ' . $r->text),
                $finding->reasons,
            ), array_map(
                static fn (Advisory $a): string => $e($a->id . ' [' . $a->severity . '] ' . $a->title),
                $finding->advisories,
            )));
        }

        foreach ($result->warnings as $warning) {
            $io->warning($e($warning));
        }

        $io->text(sprintf(
            'Empfänger: %s | fällig: %s | gesendet: %s%s',
            $result->recipients ? $e(implode(', ', $result->recipients)) : '–',
            $result->due ? 'ja' : 'nein',
            $result->sent ? 'ja' : 'nein',
            $dryRun ? ' (Probelauf)' : '',
        ));

        // 1 = Prüfung unvollständig (Teilausfall, Mailversand gescheitert) – für ein externes Monitoring.
        return $result->isSuccess() ? 0 : 1;
    }
}
