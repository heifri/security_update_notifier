<?php

declare(strict_types=1);

use SecurityUpdateNotifier\Redaxo\Settings;

/** @var rex_addon $this */

$settings = new Settings();
$csrf = rex_csrf_token::factory('security_update_notifier_exclusions');

if ('remove' === rex_post('func', 'string')) {
    if (!$csrf->isValid()) {
        echo rex_view::error(rex_i18n::msg('csrf_token_invalid'));
    } else {
        $settings->removeExclusion(rex_post('key', 'string'));
        echo rex_view::success($this->i18n('exclusion_removed'));
    }
}

$exclusions = $settings->exclusions();
if ([] === $exclusions) {
    $body = '<p>' . $this->i18n('no_exclusions') . '</p>';
} else {
    $body = '<table class="table table-striped table-hover"><thead><tr>'
        . '<th>' . $this->i18n('col_package') . '</th><th>' . $this->i18n('col_scope') . '</th><th>' . $this->i18n('col_note') . '</th>'
        . '<th>' . $this->i18n('col_by') . '</th><th class="rex-table-action"></th></tr></thead><tbody>';
    foreach ($exclusions as $exclusion) {
        [$typeAndName, $version] = array_pad(explode('@', $exclusion['key'], 2), 2, '');
        [$type, $name] = array_pad(explode(':', $typeAndName, 2), 2, '');
        $body .= '<tr>'
            . '<td>' . rex_escape('core' === $type ? 'REDAXO' : $name) . '</td>'
            . '<td>' . ('*' === $version ? $this->i18n('scope_package') : $this->i18n('scope_version', $version)) . '</td>'
            . '<td>' . ('' !== $exclusion['note'] ? rex_escape($exclusion['note']) : '<span class="text-muted">–</span>') . '</td>'
            . '<td>' . rex_escape($exclusion['user']) . '<br><small>' . rex_escape((string) rex_formatter::intlDateTime($exclusion['date'], IntlDateFormatter::MEDIUM)) . '</small></td>'
            . '<td class="rex-table-action"><form method="post" action="' . rex_url::currentBackendPage() . '">'
            . $csrf->getHiddenField() . '<input type="hidden" name="func" value="remove">'
            . '<button class="btn btn-default btn-xs" type="submit" name="key" value="' . rex_escape($exclusion['key']) . '">' . $this->i18n('exclusion_remove') . '</button>'
            . '</form></td></tr>';
    }
    $body .= '</tbody></table>';
}

$fragment = new rex_fragment();
$fragment->setVar('title', $this->i18n('exclusions'), false);
$fragment->setVar('body', '<p class="help-block">' . $this->i18n('exclusions_help') . '</p>' . $body, false);
echo $fragment->parse('core/page/section.php');
