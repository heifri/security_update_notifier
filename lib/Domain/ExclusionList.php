<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

/**
 * Vom Administrator ausgeschlossene Befunde.
 * Schlüssel: "addon:yform@5.0.2" (eine Version) oder "addon:yform@*" (ganzes Paket).
 */
final class ExclusionList
{
    /** @var array<string, true> */
    private array $keys = [];

    /**
     * @param list<string> $keys
     */
    public function __construct(array $keys)
    {
        foreach ($keys as $key) {
            $this->keys[$key] = true;
        }
    }

    /** Nur Schlüssel in der Form "addon:name@1.2.3" oder "core:redaxo@*" sind gültig. */
    public static function isValidKey(string $key): bool
    {
        // Versionen mit derselben Positivliste wie überall (TextSanitizer::identifier), Längen begrenzt.
        return 1 === preg_match('/\A(core|addon):[A-Za-z0-9_.-]{1,100}@(\*|[A-Za-z0-9._+-]{1,50})\z/', $key);
    }

    public function isExcluded(Finding $finding): bool
    {
        return isset($this->keys[$finding->key()]) || isset($this->keys[$finding->packageKey()]);
    }
}
