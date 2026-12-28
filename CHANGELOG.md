# Changelog

## 1.0.0-beta6 – unveröffentlicht

- Erkennung: Rechte-Korrekturen wie „einheitliche Anmelde- und Rechteprüfung“, „fehlerhafte Rechte-Prüfung korrigiert“ oder „nur noch angezeigt, wenn … Rechte“ sowie JavaScript-Härtungen ohne `innerHTML` bzw. mit kodierten Werten gelten jetzt als „Verdacht“. Anlass: Das Update auf MForm 10.2.2 wurde nicht gemeldet. Gegen alle 3.217 Versionsbeschreibungen des Installers geprüft: fünf werden jetzt anders eingestuft, alle nach den festgelegten Regeln.
- Belege: Ist eine Zeile zu lang, wird der Ausschnitt um das auslösende Stichwort gelegt statt immer am Zeilenanfang – sonst fiel bei langen Zeilen gerade der Grund für den Befund weg (bei MForm 10.2.2: „… gemeinsame Basis mit einheitlic…“).
- Übersicht: neue Zeile „Letzte Befund-E-Mail versandt“; ein gescheiterter Versand bleibt sichtbar, bis eine E-Mail durchgeht oder nichts mehr offen ist. „Letzte erfolgreiche Prüfung“ bezieht sich weiterhin nur auf die Datenprüfung.

## 1.0.0-beta5 – 2026-12-13

- Übersicht: „Regelmäßige Prüfung“ wird am letzten automatischen Lauf beurteilt (Cronjob-AddOn oder Konsole/System-Cron), nicht mehr am Eintrag im Cronjob-AddOn. Ein System-Cron wird damit erkannt; liegt der letzte automatische Lauf über 50 Stunden zurück, erscheint eine Warnung. Hinweis, wenn ein Cronjob eingetragen ist, aber nicht läuft (Umgebung „Frontend“/„Backend“).
- Herkunft des letzten Laufs wird gespeichert und angezeigt.
- Übersicht: Das Feld für die Begründung eines Ausschlusses hat jetzt eine sichtbare Beschriftung statt eines kaum lesbaren Platzhaltertexts.
- Konsole: neue Option `--only-errors` – Ausgabe nur, wenn die Prüfung unvollständig war. Zusammen mit der Mail-Funktion eines System-Crons ein zweiter, von REDAXO unabhängiger Alarmweg.
- README: Einrichtung der regelmäßigen Prüfung neu beschrieben (Cronjob-AddOn mit Umgebung „Script“ plus `cronjob:run` per System-Cron, oder direkt per System-Cron).
- Nach dem Update zeigt die Übersicht „noch keine automatische Prüfung“, bis der nächste Cronjob- oder System-Cron-Lauf stattgefunden hat.

## 1.0.0-beta4 – 2026-12-06

Restpunkte aus der Nachprüfung der beta3.

- Packagist: Ein vorhandener Paketeintrag mit falschem Typ (z. B. null) ist ein Formatfehler, keine leere Liste. Übersprungene Einträge ohne Versionsbereich werden gemeldet.
- Versionsbereiche: Platzhalter wie `5.18.x` gelten als nicht auswertbar (also vorsichtshalber zutreffend). Überlange Bereiche werden nicht mehr abgeschnitten, sondern als nicht auswertbar behandelt.
- Erneute Meldung auch, wenn ein bekanntes Advisory höher eingestuft wird oder nun auch die neueste Version betrifft.
- Fällige Befunde ohne Empfänger gelten als Fehlschlag (Cronjob-Log, Exit-Code 1).
- Hinweis, wenn die Sperrdatei gegen parallele Läufe nicht nutzbar ist.
- Hinweise des letzten Laufs stehen dauerhaft in der Übersicht.
- README: Verhalten des Probelaufs präzisiert.

## 1.0.0-beta3 – 2026-12-06

Nachbesserungen nach einer externen Sicherheitsprüfung. Keiner der Punkte war von außen ausnutzbar; sie betreffen die Verlässlichkeit der Meldungen.

- Ungültiges UTF-8 in einem Changelog machte die ganze Beschreibung still zu „kein Befund“. Texte werden jetzt vorher repariert; gekürzte oder nicht vollständig auswertbare Texte erscheinen als Hinweis.
- Neueste Version wird mitgemeldet, wenn sie neuer ist als die Version mit dem Sicherheitsfix („9.3.0 → 9.3.1 (neueste: 9.4.0)“).
- Advisories: Trifft eines auch auf die neueste Version noch zu, steht das im Befund („Korrektur steht noch aus“). Unbekannte Versionsbereiche gelten vorsichtshalber als zutreffend.
- Verschärft sich ein Befund (höhere Stufe, neues Advisory), wird er erneut gemeldet – auch bei „einmalig“.
- Packagist-Ausfall: Die zuletzt geholten Advisories gelten weiter, statt dass Befunde verschwinden. Unbekanntes Antwortformat ist ein Fehler, nicht „keine Advisories“.
- Installer-Daten: unerwartete Datentypen in der Versionsliste sind ein Fehler; Beschreibungen werden schon beim Einlesen begrenzt.
- Nur ein Prüflauf gleichzeitig (Dateisperre); ein zweiter wird übersprungen.
- Cronjob und Konsole melden Teilausfall und gescheiterten Mailversand als Fehlschlag (Exit-Code 1).
- Gespeicherte Befunde und Advisories werden beim Einlesen erneut bereinigt (Links nur https); Ausschluss-Schlüssel strenger geprüft.
- Der Installer-Cache wird erst beim Abruf geleert, nicht schon beim Erzeugen der Prüfklasse (betraf auch Probeläufe).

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
