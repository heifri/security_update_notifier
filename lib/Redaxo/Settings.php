<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Redaxo;

use rex_addon;
use rex_addon_interface;
use SecurityUpdateNotifier\Checker;
use SecurityUpdateNotifier\Domain\Advisory;
use SecurityUpdateNotifier\Domain\ExclusionList;
use SecurityUpdateNotifier\Domain\Finding;
use SecurityUpdateNotifier\Domain\FindingCodec;
use SecurityUpdateNotifier\Domain\Interval;
use SecurityUpdateNotifier\Domain\Level;
use SecurityUpdateNotifier\Domain\TextSanitizer;

/**
 * Typisierter Zugriff auf die Einstellungen und den Zustand in rex_config.
 * Standardwerte: package.yml (default_config). Die Rückfallwerte der Getter müssen dazu passen.
 */
final class Settings
{
    public const string RECIPIENTS_ERROR_EMAIL = 'error_email';
    public const string RECIPIENTS_ADMINS = 'admins';
    public const string RECIPIENTS_BOTH = 'both';

    private readonly rex_addon_interface $addon;

    public function __construct()
    {
        $this->addon = rex_addon::get('security_update_notifier');
    }

    public function interval(): Interval
    {
        return Interval::tryFrom((string) $this->addon->getConfig('interval')) ?? Interval::Weekly;
    }

    public function minLevel(): Level
    {
        $level = Level::tryFrom((string) $this->addon->getConfig('min_level')) ?? Level::Suspected;

        return Level::None === $level ? Level::Suspected : $level;
    }

    public function recipientsMode(): string
    {
        $mode = (string) $this->addon->getConfig('recipients');

        return in_array($mode, [self::RECIPIENTS_ERROR_EMAIL, self::RECIPIENTS_ADMINS, self::RECIPIENTS_BOTH], true)
            ? $mode
            : self::RECIPIENTS_ERROR_EMAIL;
    }

    /**
     * @return list<array{key: string, note: string, user: string, date: int}>
     */
    public function exclusions(): array
    {
        $list = $this->addon->getConfig('exclusions');

        $exclusions = [];
        foreach (is_array($list) ? $list : [] as $entry) {
            if (!is_array($entry) || !isset($entry['key'])) {
                continue;
            }
            $exclusions[] = [
                'key' => (string) $entry['key'],
                'note' => (string) ($entry['note'] ?? ''),
                'user' => (string) ($entry['user'] ?? ''),
                'date' => (int) ($entry['date'] ?? 0),
            ];
        }

        return $exclusions;
    }

    /**
     * @return list<string>
     */
    public function exclusionKeys(): array
    {
        return array_map(static fn (array $e): string => (string) $e['key'], $this->exclusions());
    }

    /**
     * @param list<array{key: string, note: string, user: string, date: int}> $exclusions
     */
    public function setExclusions(array $exclusions): void
    {
        $this->addon->setConfig('exclusions', $exclusions);
    }

    /**
     * Fügt einen Ausschluss hinzu (oder ersetzt einen mit gleichem Schlüssel).
     */
    public function addExclusion(string $key, string $note, string $user): bool
    {
        if (!ExclusionList::isValidKey($key)) {
            return false;
        }
        $list = array_values(array_filter($this->exclusions(), static fn (array $e): bool => $e['key'] !== $key));
        $list[] = ['key' => $key, 'note' => mb_substr(TextSanitizer::text($note), 0, 500), 'user' => TextSanitizer::text($user), 'date' => time()];
        $this->setExclusions($list);

        return true;
    }

    public function removeExclusion(string $key): void
    {
        if (!ExclusionList::isValidKey($key)) {
            return;
        }
        $this->setExclusions(array_values(array_filter($this->exclusions(), static fn (array $e): bool => $e['key'] !== $key)));
    }

    /**
     * Befunde des letzten Laufs (für die Übersicht).
     *
     * @return list<Finding>
     */
    public function lastFindings(): array
    {
        return FindingCodec::decode($this->addon->getConfig('last_findings'));
    }

    /**
     * @param list<Finding> $findings
     */
    public function setLastFindings(array $findings): void
    {
        $this->addon->setConfig('last_findings', FindingCodec::encode($findings));
    }

    /**
     * @return array<string, array{first: int, last: int|null, level?: string, advisories?: list<string>, severities?: array<string, int>, latest_affected?: bool}>
     */
    public function state(): array
    {
        $raw = $this->addon->getConfig('state');

        // Nachsichtig einlesen: Unbrauchbare Einträge fallen weg, unbekannte Felder werden ignoriert.
        $state = [];
        foreach (is_array($raw) ? $raw : [] as $key => $entry) {
            if (!is_string($key) || !is_array($entry) || !is_numeric($entry['first'] ?? null)) {
                continue;
            }
            $clean = ['first' => (int) $entry['first'], 'last' => is_numeric($entry['last'] ?? null) ? (int) $entry['last'] : null];
            if (is_string($entry['level'] ?? null)) {
                $clean['level'] = $entry['level'];
            }
            if (is_array($entry['advisories'] ?? null)) {
                $clean['advisories'] = array_values(array_map(strval(...), array_filter($entry['advisories'], is_scalar(...))));
            }
            if (is_array($entry['severities'] ?? null)) {
                $clean['severities'] = [];
                foreach ($entry['severities'] as $id => $rank) {
                    if (is_numeric($rank)) {
                        $clean['severities'][(string) $id] = (int) $rank;
                    }
                }
            }
            if (is_bool($entry['latest_affected'] ?? null)) {
                $clean['latest_affected'] = $entry['latest_affected'];
            }
            $state[$key] = $clean;
        }

        return $state;
    }

    /**
     * @param array<string, array{first: int, last: int|null, level?: string, advisories?: list<string>, severities?: array<string, int>, latest_affected?: bool}> $state
     */
    public function setState(array $state): void
    {
        $this->addon->setConfig('state', $state);
    }

    /**
     * Zuletzt erfolgreich von Packagist geholte Advisories – Ersatz bei einem Ausfall.
     *
     * @return list<Advisory>
     */
    public function cachedAdvisories(): array
    {
        return FindingCodec::decodeAdvisories($this->addon->getConfig('advisories_cache'));
    }

    /**
     * @param list<Advisory> $advisories
     */
    public function setCachedAdvisories(array $advisories, int $timestamp): void
    {
        $this->addon->setConfig('advisories_cache', FindingCodec::encodeAdvisories($advisories));
        $this->addon->setConfig('advisories_cache_time', $timestamp);
    }

    /**
     * Hinweise des letzten Laufs (für die Übersicht).
     *
     * @return list<string>
     */
    public function lastWarnings(): array
    {
        $list = $this->addon->getConfig('last_warnings');

        return array_values(array_map(
            static fn (mixed $w): string => TextSanitizer::text((string) $w),
            array_filter(is_array($list) ? $list : [], is_scalar(...)),
        ));
    }

    /**
     * @param list<string> $warnings
     */
    public function setLastWarnings(array $warnings): void
    {
        $this->addon->setConfig('last_warnings', array_slice(array_map(TextSanitizer::text(...), $warnings), 0, 50));
    }

    public function timestamp(string $key): ?int
    {
        $value = $this->addon->getConfig($key);

        return is_numeric($value) ? (int) $value : null;
    }

    public function setValue(string $key, mixed $value): void
    {
        $this->addon->setConfig($key, $value);
    }

    /** Herkunft des letzten Laufs (Checker::SOURCE_*) oder null. */
    public function lastSource(): ?string
    {
        $source = $this->addon->getConfig('last_source');

        return in_array($source, [Checker::SOURCE_CRONJOB, Checker::SOURCE_CONSOLE, Checker::SOURCE_BACKEND], true) ? $source : null;
    }

    /** Letzter gescheiterter Versand einer Befund-E-Mail, bis zum nächsten erfolgreichen Versand. */
    public function mailError(): ?string
    {
        return $this->text('mail_error');
    }

    public function lastError(): ?string
    {
        return $this->text('last_error');
    }

    public function advisoryError(): ?string
    {
        return $this->text('advisory_error');
    }

    private function text(string $key): ?string
    {
        $value = $this->addon->getConfig($key);

        return is_string($value) && '' !== $value ? $value : null;
    }
}
