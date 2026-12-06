<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

/**
 * Ein Befund: Für ein installiertes Paket gibt es ein Update mit Sicherheitsbezug.
 */
final readonly class Finding
{
    /**
     * @param list<Reason>   $reasons        Belege, neueste Version zuerst
     * @param list<Advisory> $advisories     passende Advisories (nur Core)
     * @param string         $latestVersion  neueste verfügbare Version ('' = unbekannt)
     * @param bool           $latestAffected trifft ein Advisory auch noch auf die neueste Version zu?
     */
    public function __construct(
        public string $type,
        public string $package,
        public string $installedVersion,
        public string $targetVersion,
        public Level $level,
        public array $reasons,
        public array $advisories = [],
        public string $latestVersion = '',
        public bool $latestAffected = false,
    ) {}

    /** Die neueste Version, wenn sie von der Zielversion abweicht – sonst null. */
    public function newerThanTarget(): ?string
    {
        return '' !== $this->latestVersion && $this->latestVersion !== $this->targetVersion ? $this->latestVersion : null;
    }

    /** Eindeutiger Schlüssel, z. B. "addon:yform@5.0.2". */
    public function key(): string
    {
        return $this->type . ':' . $this->package . '@' . $this->targetVersion;
    }

    /** Schlüssel für einen Ausschluss des ganzen Pakets, z. B. "addon:yform@*". */
    public function packageKey(): string
    {
        return $this->type . ':' . $this->package . '@*';
    }
}
