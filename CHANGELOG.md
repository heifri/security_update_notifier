# Changelog

## 1.0.0-beta2 – 2026-12-06

- Benennung vereinheitlicht: Backend-Titel „Sicherheitsupdate-Benachrichtigung“ (wie auf redaxo.org), Menüeintrag „Sicherheitsupdates?“, durchgehend „Sicherheitsupdates“ ohne Bindestrich – auch im Mail-Betreff und beim Cronjob-Typ. Bereits angelegte Cronjobs laufen unverändert weiter.
- Hinweis in der E-Mail gekürzt, damit die Zeile nicht umbricht.
- CI: actions/checkout auf v7 (Node.js 24).

## 1.0.0-beta1 – 2026-12-06

- Gerüst des AddOns angelegt (Etappe 1).
- Detector: stuft Versionsbeschreibungen als declared, suspected oder none ein; geprüft gegen 52 echte Fälle (Etappe 2).
- REDAXO-Anbindung: Installer- und Advisory-Quelle, Einstellungen in rex_config, Empfänger, Sammel-E-Mail, Warnung bei mehrtägigem Ausfall der Prüfung; Konsolen-Befehl `security_update_notifier:check` (Etappe 3).
- Cronjob-Typ „Sicherheits-Updates prüfen“; Übersichtsseite mit Status (letzte Prüfung, Fehler, Cronjob eingerichtet?) und Button „Jetzt prüfen“ (Etappe 4).
- Ausfallsicherheit: nachsichtige Plausibilitätsprüfung der Installer-Daten, getrennte Abfrage von AddOns und Core, gespeicherte Packagist-Warnung, Warn-Frist ab dem ersten Fehlschlag.
- Backend: Übersicht mit gespeicherten Befunden und Ausschluss-Buttons, Liste der Ausnahmen, Einstellungen (Erinnerung, Empfänger, Mindeststufe) mit Anzeige der aktuellen Empfänger (Etappe 5).
- Härtung: Standardwerte über `default_config` in package.yml (greift auch bei Updates), Entwicklungswerkzeuge nach `tools/vendor` (REDAXO lädt `vendor/` eines AddOns automatisch), Timeout für die Packagist-Abfrage, PHPStan prüft gegen PHP 8.3 bis 8.5 (Etappe 6).
- Eingaben begrenzt: Packagist-Antwort max. 1 MB, Changelog-Texte max. 64 KB / 2.000 Zeichen pro Zeile, PCRE-Fehler brechen den Lauf nicht mehr ab; hart abgebrochene Läufe (Speicher-/Zeitlimit) werden beim nächsten Lauf erkannt.
- Ausgegebene Texte aus Changelogs und Advisories werden von HTML/XML-Tags befreit (auch kodierten) und nach einer Positivliste bereinigt (ISO 8859-1 plus deutsche Satzzeichen); Paketnamen, Versionen und Links streng geprüft.
- Untergrenzen gesenkt: REDAXO ab 5.18 (statt 5.21), install ab 2.12.1, phpmailer ab 2.14; geprüft per `dev/compat-check.sh` und auf PHP 8.3 + REDAXO 5.18.0.
- Advisories nach Schwere geordnet (critical, high, medium, low); in der E-Mail höchstens 5 je Befund, der Rest im Backend.
- Fehlermeldungen von außen, Konsolenausgabe und Begründungen für Ausschlüsse zusätzlich bereinigt bzw. maskiert.
