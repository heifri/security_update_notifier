<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Redaxo;

use rex;
use rex_file;
use rex_i18n;
use rex_mailer;
use rex_path;
use RuntimeException;
use SecurityUpdateNotifier\Domain\Finding;

/**
 * Versendet die Sammel-E-Mail über PHPMailer (reiner Text: robust und überall lesbar).
 */
final class Mailer
{
    /** Höchstens so viele Belege je Befund; der Rest steht in der Übersicht im Backend. */
    private const int MAX_REASONS = 3;

    /** Höchstens so viele Advisories je Befund (bereits nach Schwere geordnet). */
    private const int MAX_ADVISORIES = 5;

    /**
     * @param list<Finding> $findings
     * @param list<string>  $recipients
     */
    public function sendFindings(array $findings, array $recipients): void
    {
        // gesicherte zuerst, darin der Core vorn
        usort($findings, static function (Finding $a, Finding $b): int {
            return [$b->level->rank(), (int) ('core' === $b->type), $a->package] <=> [$a->level->rank(), (int) ('core' === $a->type), $b->package];
        });

        $lines = [$this->t('mail_intro', rex::getServerName(), rex::getServer()), ''];
        foreach ($findings as $finding) {
            $name = 'core' === $finding->type ? 'REDAXO' : $finding->package;
            $latest = $finding->newerThanTarget();
            $lines[] = sprintf(
                '• %s %s → %s%s – %s',
                $name,
                $finding->installedVersion,
                $finding->targetVersion,
                null !== $latest ? ' (' . $this->t('latest', $latest) . ')' : '',
                $this->t('level_' . $finding->level->value),
            );
            if ($finding->latestAffected) {
                $lines[] = '    ' . $this->t('latest_affected', $finding->latestVersion);
            }

            foreach (array_slice($finding->reasons, 0, self::MAX_REASONS) as $reason) {
                $suffix = $reason->level !== $finding->level ? ' (' . $this->t('level_short_' . $reason->level->value) . ')' : '';
                $lines[] = sprintf('    %s: %s%s', $reason->version, $reason->text, $suffix);
            }
            $more = count($finding->reasons) - self::MAX_REASONS;
            if ($more > 0) {
                $lines[] = '    ' . $this->t('mail_more_reasons', (string) $more);
            }
            foreach (array_slice($finding->advisories, 0, self::MAX_ADVISORIES) as $advisory) {
                $lines[] = sprintf('    %s (%s): %s', $advisory->id, $advisory->severity, $advisory->title);
            }
            $moreAdvisories = count($finding->advisories) - self::MAX_ADVISORIES;
            if ($moreAdvisories > 0) {
                $lines[] = '    ' . $this->t('mail_more_advisories', (string) $moreAdvisories);
            }
            $lines[] = '';
        }
        $lines[] = $this->t('mail_hint_compat');
        $lines[] = '';
        $lines[] = $this->t('mail_footer', rex::getServer() . 'redaxo/index.php?page=security_update_notifier/overview');

        $this->send($this->t('mail_subject', rex::getServerName(), (string) count($findings)), implode("\n", $lines), $recipients);
    }

    /**
     * @param list<string> $recipients
     */
    public function sendFailure(string $error, ?int $lastSuccess, array $recipients): void
    {
        $since = null === $lastSuccess ? '–' : date('d.m.Y H:i', $lastSuccess);
        $body = $this->t('mail_failure_body', rex::getServerName(), $since) . "\n\n" . $this->t('mail_failure_error', $error);

        $this->send($this->t('mail_failure_subject', rex::getServerName()), $body, $recipients);
    }

    /**
     * @param list<string> $recipients
     */
    private function send(string $subject, string $body, array $recipients): void
    {
        $mail = new rex_mailer();
        $mail->isHTML(false);
        $mail->Subject = $subject;
        $mail->Body = $body;
        foreach ($recipients as $recipient) {
            $mail->addAddress($recipient);
        }
        if (!$mail->send()) {
            throw new RuntimeException('Mailversand fehlgeschlagen: ' . $mail->ErrorInfo);
        }
    }

    private function t(string $key, string ...$args): string
    {
        // Ohne HTML-Maskierung, weil die Mail reiner Text ist.
        return rex_i18n::rawMsgInLocale('security_update_notifier_' . $key, self::systemLocale(), ...$args);
    }

    /**
     * Die in „System“ eingestellte Sprache. Nicht rex::getProperty('lang'): Das ist im Backend die
     * Sprache des Benutzers und auf der Konsole immer en_gb (REDAXO setzt das in core/console.php).
     */
    private static function systemLocale(): string
    {
        $config = rex_file::getConfig(rex_path::coreData('config.yml'));
        $lang = is_string($config['lang'] ?? null) ? $config['lang'] : 'en_gb';

        return in_array($lang, rex_i18n::getLocales(), true) ? $lang : 'en_gb';
    }
}
