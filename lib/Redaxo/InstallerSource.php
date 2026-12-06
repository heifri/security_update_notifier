<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Redaxo;

use rex;
use rex_addon;
use rex_api_install_core_update;
use rex_install_packages;
use rex_install_webservice;
use SecurityUpdateNotifier\Domain\Candidate;
use SecurityUpdateNotifier\Domain\InstallerData;
use SecurityUpdateNotifier\Domain\TextSanitizer;

/**
 * Einzige Stelle, die die Installer-Klassen von REDAXO benutzt.
 * Ändert sich deren API, ist nur diese Datei betroffen.
 */
final class InstallerSource
{
    private bool $fresh = false;

    /**
     * Holt beim ersten Abruf frische Daten (einmal je Instanz). Bewusst nicht im Konstruktor:
     * Sonst leerte schon das Erzeugen des Checkers den Installer-Cache – auch bei einem
     * Probelauf und bevor die Sperre gegen parallele Läufe greift.
     */
    private function refresh(): void
    {
        if ($this->fresh) {
            return;
        }
        // Erst den ganzen Webservice-Cache leeren: Das setzt dessen internen Cache auf [].
        // rex_install_packages::deleteCache() allein löst sonst bei leerer/abgelaufener
        // Cache-Datei eine PHP-Warnung im Installer aus (foreach über null, REDAXO bis mind. 5.21.6).
        rex_install_webservice::deleteCache();
        rex_install_packages::deleteCache();
        $this->fresh = true;
    }

    /**
     * Nur installierte AddOns (auch deaktivierte). Bloß heruntergeladene werden übergangen,
     * obwohl der Installer sie mitliefert.
     *
     * @return list<Candidate>
     */
    public function addonCandidates(): array
    {
        $this->refresh();
        // Plausibilität: Ohne erkennbare Paketliste wäre „keine Updates“ eine stille Fehlmeldung.
        // Kostet keine zusätzliche Abfrage, die Liste wird vom Installer zwischengespeichert.
        InstallerData::assertPlausiblePackageList(rex_install_packages::getAddPackages());

        $candidates = [];
        foreach (rex_install_packages::getUpdatePackages() as $name => $package) {
            $name = (string) $name;
            if (TextSanitizer::identifier($name) !== $name || '' === $name) {
                continue; // ungewöhnlicher Paketname – kein installiertes AddOn kann so heißen
            }
            $addon = rex_addon::get($name);
            if (!$addon->isInstalled()) {
                continue;
            }
            $candidates[] = new Candidate(
                Candidate::TYPE_ADDON,
                $name,
                (string) $addon->getVersion(),
                InstallerData::versionsStrict($package['files'], 'AddOn ' . $name),
            );
        }

        return $candidates;
    }

    public function coreCandidate(): Candidate
    {
        $this->refresh();
        return new Candidate(
            Candidate::TYPE_CORE,
            'redaxo',
            rex::getVersion(),
            InstallerData::versionsStrict(rex_api_install_core_update::getVersions(), 'Core'),
        );
    }
}
