<?php

declare(strict_types=1);

use SecurityUpdateNotifier\Redaxo\RecipientResolver;
use SecurityUpdateNotifier\Redaxo\Settings;

/** @var rex_addon $this */

$form = rex_config_form::factory($this->getName());

$field = $form->addSelectField('interval');
$field->setLabel($this->i18n('setting_interval'));
$field->getSelect()->addOption($this->i18n('interval_once'), 'once');
$field->getSelect()->addOption($this->i18n('interval_daily'), 'daily');
$field->getSelect()->addOption($this->i18n('interval_weekly'), 'weekly');
$field->setNotice($this->i18n('setting_interval_notice'));

$field = $form->addSelectField('recipients');
$field->setLabel($this->i18n('setting_recipients'));
$field->getSelect()->addOption($this->i18n('recipients_error_email'), Settings::RECIPIENTS_ERROR_EMAIL);
$field->getSelect()->addOption($this->i18n('recipients_admins'), Settings::RECIPIENTS_ADMINS);
$field->getSelect()->addOption($this->i18n('recipients_both'), Settings::RECIPIENTS_BOTH);
$field->setNotice($this->i18n('setting_recipients_notice'));

$field = $form->addSelectField('min_level');
$field->setLabel($this->i18n('setting_min_level'));
$field->getSelect()->addOption($this->i18n('min_level_suspected'), 'suspected');
$field->getSelect()->addOption($this->i18n('min_level_declared'), 'declared');
$field->setNotice($this->i18n('setting_min_level_notice'));

$fragment = new rex_fragment();
$fragment->setVar('class', 'edit', false);
$fragment->setVar('title', $this->i18n('settings'), false);
$fragment->setVar('body', $form->get(), false);
echo $fragment->parse('core/page/section.php');

// --- Wer bekäme die Mail jetzt? -------------------------------------------
$recipients = (new RecipientResolver())->resolve((new Settings())->recipientsMode());
if ([] === $recipients) {
    echo rex_view::warning($this->i18n('recipients_none')
        . ' <a href="' . rex_url::backendPage('system/settings') . '">' . $this->i18n('link_system') . '</a> · '
        . '<a href="' . rex_url::backendPage('users/users') . '">' . $this->i18n('link_users') . '</a>');
} else {
    echo rex_view::info($this->i18n('recipients_current', implode(', ', $recipients)));
}
