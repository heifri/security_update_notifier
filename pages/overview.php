<?php

declare(strict_types=1);

use SecurityUpdateNotifier\Checker;
use SecurityUpdateNotifier\Domain\ExclusionList;
use SecurityUpdateNotifier\Domain\ScheduleHealth;
use SecurityUpdateNotifier\Redaxo\CronjobStatus;
use SecurityUpdateNotifier\Redaxo\Settings;

/** @var rex_addon $this */

$settings = new Settings();
$csrf = rex_csrf_token::factory('security_update_notifier_overview');
$func = rex_post('func', 'string');

// --- Aktionen -------------------------------------------------------------
if ('' !== $func && !$csrf->isValid()) {
    echo rex_view::error(rex_i18n::msg('csrf_token_invalid'));
} elseif ('check' === $func) {
    $result = (new Checker())->run(false, 'force' === rex_post('mode', 'string'));
    if ($result->skipped) {
        echo rex_view::warning($this->i18n('check_running'));
    } elseif (null !== $result->error) {
        echo rex_view::error(rex_escape($result->error));
    } else {
        echo rex_view::success($this->i18n('check_done', (string) count($result->open), $result->sent ? $this->i18n('yes') : $this->i18n('no')));
    }
    foreach ($result->skipped ? [] : $result->warnings as $warning) {
        echo rex_view::warning(rex_escape($warning));
    }
} elseif ('exclude' === $func) {
    $key = rex_post('key', 'string');
    $user = rex::getUser()?->getLogin() ?? '';
    if ($settings->addExclusion($key, rex_post('note', 'string'), $user)) {
        echo rex_view::success($this->i18n('excluded_done', $key));
    } else {
        echo rex_view::error($this->i18n('excluded_invalid'));
    }
}

// --- Status ---------------------------------------------------------------
$format = static fn (?int $ts): string => null === $ts ? '–' : (string) rex_formatter::intlDateTime($ts, IntlDateFormatter::MEDIUM);
$cron = CronjobStatus::isScheduled();

$rows = [
    [$this->i18n('status_last_check'), rex_escape($format($settings->timestamp('last_check')))],
    [$this->i18n('status_last_success'), rex_escape($format($settings->timestamp('last_success')))],
    [$this->i18n('status_last_mail'), rex_escape($format($settings->timestamp('last_mail_sent')))],
];
if (null !== $settings->mailError()) {
    $rows[] = [$this->i18n('status_mail_error'), '<span class="text-danger">' . $this->i18n('status_mail_failed_at', $format($settings->timestamp('mail_failed_at'))) . '</span>'
        . '<br><small>' . rex_escape((string) $settings->mailError()) . '</small>'];
}
if (null !== $settings->lastError()) {
    $since = $settings->timestamp('failing_since');
    $rows[] = [$this->i18n('status_last_error'), '<span class="text-danger">' . rex_escape((string) $settings->lastError()) . '</span>'
        . (null !== $since ? '<br><small>' . $this->i18n('status_failing_since', $format($since)) . '</small>' : '')];
}
if (null !== $settings->advisoryError()) {
    $rows[] = [$this->i18n('status_advisories'), '<span class="text-warning">' . $this->i18n('status_advisories_unavailable') . '</span><br><small>' . rex_escape((string) $settings->advisoryError()) . '</small>'];
}
$lastWarnings = $settings->lastWarnings();
if ([] !== $lastWarnings) {
    $rows[] = [$this->i18n('status_last_warnings'), '<ul class="list-unstyled text-warning">'
        . implode('', array_map(static fn (string $w): string => '<li>' . rex_escape($w) . '</li>', $lastWarnings)) . '</ul>'];
}
// Regelmäßige Prüfung: beurteilt am letzten automatischen Lauf (Cronjob-AddOn oder System-Cron) –
// einen System-Cron sieht das AddOn sonst nicht, und ein eingetragener Cronjob läuft nicht zwingend.
$lastAuto = $settings->timestamp('last_automatic_check');
$health = ScheduleHealth::of($lastAuto, time());
$source = $settings->lastSource();
$sourceText = null !== $source && Checker::SOURCE_BACKEND !== $source ? $this->i18n('source_' . $source) : '';
$schedule = match ($health) {
    ScheduleHealth::Ok => '<span class="text-success">' . $this->i18n('status_schedule_ok', $format($lastAuto)) . '</span>'
        . ('' !== $sourceText ? ' <small class="text-muted">(' . $this->i18n('status_schedule_last_via', $sourceText) . ')</small>' : ''),
    ScheduleHealth::Stale => '<span class="text-danger">' . $this->i18n('status_schedule_stale', $format($lastAuto)) . '</span>',
    ScheduleHealth::Never => '<span class="text-warning">' . $this->i18n('status_schedule_never') . '</span>',
};
if (ScheduleHealth::Ok !== $health) {
    $schedule .= '<br><small>' . match ($cron) {
        true => $this->i18n('status_cronjob_active_not_running'),
        false => $this->i18n('status_cronjob_missing') . ' – <a href="' . rex_url::backendPage('cronjob/cronjobs', ['func' => 'add']) . '">' . $this->i18n('status_cronjob_add') . '</a>',
        null => $this->i18n('status_cronjob_unavailable'),
    } . '</small>';
}
$rows[] = [$this->i18n('status_cronjob'), $schedule];

$table = '<table class="table table-condensed"><tbody>';
foreach ($rows as [$label, $value]) {
    $table .= '<tr><th class="rex-table-width-6">' . rex_escape($label) . '</th><td>' . $value . '</td></tr>';
}
$table .= '</tbody></table>';

$checkForm = '<form method="post" action="' . rex_url::currentBackendPage() . '">'
    . $csrf->getHiddenField()
    . '<input type="hidden" name="func" value="check">'
    . '<button class="btn btn-primary" type="submit" name="mode" value="normal">' . $this->i18n('check_now') . '</button> '
    . '<button class="btn btn-default" type="submit" name="mode" value="force">' . $this->i18n('check_now_force') . '</button>'
    . '</form>';

$fragment = new rex_fragment();
$fragment->setVar('title', $this->i18n('status'), false);
$fragment->setVar('body', $table, false);
$fragment->setVar('footer', $checkForm, false);
echo $fragment->parse('core/page/section.php');

// --- Befunde des letzten Laufs ---------------------------------------------
$exclusions = new ExclusionList($settings->exclusionKeys());
$minLevel = $settings->minLevel();
$body = '';

foreach ($settings->lastFindings() as $finding) {
    $name = 'core' === $finding->type ? 'REDAXO' : $finding->package;
    $excluded = $exclusions->isExcluded($finding);
    $belowMin = !$finding->level->isAtLeast($minLevel);

    $badges = '<span class="label label-' . ('declared' === $finding->level->value ? 'danger' : 'warning') . '">' . $this->i18n('level_short_' . $finding->level->value) . '</span>';
    if ($excluded) {
        $badges .= ' <span class="label label-default">' . $this->i18n('badge_excluded') . '</span>';
    } elseif ($belowMin) {
        $badges .= ' <span class="label label-default">' . $this->i18n('badge_below_min') . '</span>';
    }

    $latest = $finding->newerThanTarget();
    $body .= '<div class="panel panel-default"><div class="panel-heading"><strong>' . rex_escape($name) . '</strong> '
        . rex_escape($finding->installedVersion . ' → ' . $finding->targetVersion)
        . (null !== $latest ? ' <small class="text-muted">(' . $this->i18n('latest', $latest) . ')</small>' : '')
        . ' ' . $badges . '</div><div class="panel-body">'
        . ($finding->latestAffected ? '<p class="text-danger">' . $this->i18n('latest_affected', $finding->latestVersion) . '</p>' : '')
        . '<ul>';
    foreach ($finding->reasons as $reason) {
        $body .= '<li><strong>' . rex_escape($reason->version) . ':</strong> ' . rex_escape($reason->text)
            . ($reason->level !== $finding->level ? ' <small class="text-muted">(' . $this->i18n('level_short_' . $reason->level->value) . ')</small>' : '') . '</li>';
    }
    foreach ($finding->advisories as $advisory) {
        $label = rex_escape($advisory->id . ' (' . $advisory->severity . '): ' . $advisory->title);
        $body .= '<li>' . ('' !== $advisory->link ? '<a href="' . rex_escape($advisory->link) . '" target="_blank" rel="noopener noreferrer">' . $label . '</a>' : $label) . '</li>';
    }
    $body .= '</ul>';

    if (!$excluded) {
        // Sichtbare Beschriftung statt Platzhaltertext: Der ist im Backend so blass, dass man ihn übersieht.
        $noteId = 'sun-note-' . md5($finding->key());
        $body .= '<form method="post" action="' . rex_url::currentBackendPage() . '" class="form-inline">'
            . $csrf->getHiddenField()
            . '<input type="hidden" name="func" value="exclude">'
            . '<label for="' . $noteId . '" style="font-weight: normal">' . $this->i18n('exclude_note') . '</label> '
            . '<input type="text" id="' . $noteId . '" name="note" class="form-control input-sm" style="min-width: 20em" maxlength="500" placeholder="' . rex_escape($this->i18n('exclude_note_example')) . '"> '
            . '<button class="btn btn-default btn-sm" type="submit" name="key" value="' . rex_escape($finding->key()) . '">' . $this->i18n('exclude_version', $finding->targetVersion) . '</button> '
            . '<button class="btn btn-default btn-sm" type="submit" name="key" value="' . rex_escape($finding->packageKey()) . '">' . $this->i18n('exclude_package') . '</button>'
            . '</form>';
    }
    $body .= '</div></div>';
}

if ('' === $body) {
    $body = '<p>' . (null === $settings->timestamp('last_success') ? $this->i18n('no_check_yet') : $this->i18n('no_findings')) . '</p>';
}

$fragment = new rex_fragment();
$fragment->setVar('title', $this->i18n('findings'), false);
$fragment->setVar('body', $body, false);
echo $fragment->parse('core/page/section.php');
