<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

/**
 * Ein Befund: Für ein installiertes Paket gibt es ein Update mit Sicherheitsbezug.
 */
final readonly class Finding
{
    /**
     * @param list<Reason>   $reasons    Belege, neueste Version zuerst
     * @param list<Advisory> $advisories passende Advisories (nur Core)
     */
    public function __construct(
        public string $type,
        public string $package,
        public string $installedVersion,
        public string $targetVersion,
        public Level $level,
        public array $reasons,
        public array $advisories = [],
    ) {}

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
