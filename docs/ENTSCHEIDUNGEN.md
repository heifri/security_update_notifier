# Entscheidungen – security_update_notifier

Stand: Ende Etappe 0 (05.12.2026). Grundlage: Dump `dump-20261205-051031.json` aus der Testumgebung.

## Name und Rahmen
- AddOn-Schlüssel: `security_update_notifier`; Name und Backend-Titel „Sicherheitsupdate-Benachrichtigung“ (wie auf redaxo.org), Menüeintrag „Sicherheitsupdates?“; durchgehend „Sicherheitsupdate(s)“ ohne Bindestrich (seit 1.0.0-beta2).
- Zielplattform: REDAXO `^5.18` (schließt REDAXO 6 aus), PHP `>=8.3`, install `^2.12.1`, phpmailer `^2.14`, cronjob optional; keine Composer-Abhängigkeiten.
- Herleitung der Untergrenzen (dev/compat-check.sh, Core-Changelog): Die REDAXO-API wäre ab 5.13 ausreichend (`rex_formatter::intlDateTime`), alles andere ab 5.10. Die Grenze setzt PHP: Das AddOn braucht 8.3 (typisierte Klassenkonstanten), REDAXO hat PHP-8.3-Korrekturen in 5.16 und 5.18. Ein Absenken auf PHP 8.1/8.2 wäre technisch harmlos, hieße aber, veraltetes PHP dauerhaft mitzutesten – bewusst nicht gemacht.
- REDAXO 6 später als eigener Branch; Fachlogik ohne `rex_`-Klassen, damit nur die Anbindung neu geschrieben werden muss.

## Was geprüft wird
- **Nur installierte AddOns** (`rex_addon::isInstalled()`, also auch installierte, aber deaktivierte).
  Bloß heruntergeladene AddOns werden weder gemeldet noch angezeigt – obwohl der Installer sie in `getUpdatePackages()` mitliefert.
- **Core** über die Core-Update-Liste; die Systemaddons sind darin mit abgedeckt (ihre Changelogs stehen in der Core-Beschreibung).
- **Alle Zwischenversionen** zwischen installierter und neuester Version werden ausgewertet.

## Quellen
- Installer-Webservice (AddOns und Core) – Hauptquelle. Liefert keine Angaben zur Verträglichkeit (REDAXO/PHP) der Update-Versionen.
- Core: Abschnitt `### Security` im Changelog ist führend (enthält oft GHSA-Kennungen).
- Packagist-Advisories für `redaxo/source`: ergänzend (Einstufung low/medium/high). Hinkt nachweislich hinterher.

## Erkennung (Stufen)
- `declared`, `suspected`, `none` – Definitionen und Regeln in `tests/fixtures/detector_cases.json` (52 Fälle, von Hand eingestuft).
- Umsetzung: `lib/Domain/Detector.php`, zeilenweise Regeln. Gegenprobe über alle 3.196 Beschreibungen des Installers: 120 declared, 32 suspected; unter den suspected ca. 4 bekannte Fehlalarme (z. B. „korrigiertes Escaping“ im iCal-Export). Für die Stufe „Verdacht“ hingenommen.
- Auch Core-Versionen ohne eigenen Security-Abschnitt können über die mitgelieferten Systemaddon-Changelogs `declared` sein (Beispiel 5.21.3).

## Benachrichtigung
- Ein Befund je Paket: Zielversion ist die neueste Version mit Sicherheitsbezug, Stufe die höchste aller Zwischenversionen. Schlüssel `addon:yform@5.0.2`.
- Zusätzlich wird die neueste verfügbare Version mitgemeldet („neueste: 9.4.0“), wenn sie neuer ist als die Zielversion. Empfohlen wird nie eine ältere Version, nur weil sie eine bestimmte Lücke nicht mehr hat: Einzelentwickler pflegen ältere Stände meist nicht weiter, später behobene Fehler können dort fortbestehen (beta3, Anlass: externe Prüfung SUN-10).
- Advisories ohne Changelog-Treffer: Ziel ist die neueste Version. Trifft ein Advisory auch auf sie noch zu, steht das ausdrücklich im Befund („Korrektur steht noch aus“).
- Verschärft sich ein bekannter Befund (höhere Stufe, neues Advisory zur selben Zielversion, höhere Schwere eines bekannten Advisories, neueste Version jetzt auch betroffen – seit beta4), gilt er als neu und wird – auch bei „einmalig“ – erneut gemeldet. Abschwächungen lösen nichts aus. Zustände aus älteren Versionen ohne diese Angaben gelten als unverändert (keine Meldewelle nach dem Update).
- Pro Lauf höchstens eine Sammel-E-Mail mit allen offenen Befunden; fällig, sobald ein Befund fällig ist (neue sofort).
- Ausschluss je Version (Standard) oder fürs ganze Paket (`addon:yform@*`).
- Vorläufige Standardwerte: Erinnerung wöchentlich, Empfänger Fehler-Adresse, Mindeststufe „Verdacht“.
- Schlägt die Prüfung länger als 3 Tage ununterbrochen fehl (gerechnet ab dem ersten Fehlschlag, `failing_since`): höchstens eine Warn-Mail pro Tag.

## Ausfälle und Plausibilität
- AddOn- und Core-Abfrage getrennt; bei Teilausfall wird der Rest gemeldet, der Teilausfall zählt als Fehler.
- Plausibilitätsprüfung bewusst nachsichtig (`Domain/InstallerData`): verlangt nur Pakete mit Versionen mit Versionsnummer. Zusätzliche, fehlende oder anders typisierte Nebenfelder sind kein Fehler. Fehler nur, wenn die Daten offensichtlich unbrauchbar sind – sonst sähe ein Formatwechsel aus wie „alles aktuell“.
- Packagist-Ausfall ist eine gespeicherte Warnung (`advisory_error`), kein Fehler. Dann gelten die zuletzt erfolgreich geholten Advisories weiter (`advisories_cache`), sonst verschwänden Befunde, die nur auf einem Advisory beruhen.
- Packagist-Antwort: Fehlt der Schlüssel `advisories`, stimmen die Typen nicht oder hat kein einziger Eintrag einen Versionsbereich, ist das ein Formatfehler (Warnung) – nicht „keine Advisories“.
- Versionsbereiche, die der eigene Parser nicht versteht (`^`, `~`, `*`, `x`-Platzhalter, Bereiche mit „-“, über 500 Zeichen), gelten vorsichtshalber als zutreffend, mit Hinweis. Packagist liefert sie heute nicht; `composer/semver` bewusst nicht eingebunden (keine Laufzeitabhängigkeiten).
- Nur ein Prüflauf gleichzeitig: Dateisperre `data/addons/security_update_notifier/run.lock` (`flock`, nicht blockierend). Kann das Dateisystem nicht sperren, wird ohne Sperre geprüft.
- Cronjob und Konsole melden Teilausfall und gescheiterten Mailversand als Fehlschlag (Exit-Code 1), reine Warnungen nicht.
- Der Installer-Cache wird erst beim ersten Abruf geleert, nicht schon beim Erzeugen der Klasse.

## Sprache der E-Mail
- Immer die in „System“ eingestellte Sprache, gelesen aus `data/core/config.yml`. `rex::getProperty('lang')` taugt nicht: im Backend die Sprache des Benutzers, auf der Konsole fest `en_gb`.

## Empfänger
- Fehler-Adresse aus „System“ und/oder aktive Admins mit E-Mail-Adresse.
- Admins haben nach dem Setup typischerweise keine E-Mail-Adresse → Rückfall auf die Fehler-Adresse und deutliche Warnung im Backend, wenn niemand erreichbar ist.

## Später (eigene Ausbaustufe)
- Prüfung des Unterbaus (PHP, Datenbank, ggf. Betriebssystem). Achtung: Backports der Distributionen; Abgrenzung zu upkeep (Extension Point `UPKEEP_PHP_ADVISORIES`).
- osv.dev als Rückfall-Quelle für Core-Advisories, wenn Packagist nicht erreichbar ist (vor dem gespeicherten Stand `advisories_cache`). Abfrage über Paket und Version (`pkg:composer/redaxo/source`), nicht über Versionsbereiche: liefert dann nur die GHSA-Einträge (Ökosystem Packagist), nicht die aus CVE-Einträgen umgewandelten Git-Datensätze – die sind für REDAXO unzuverlässig (alle Versionen betroffen, keine behobene Version, Einzelversionen). Inhaltlich derselbe Bestand wie bei Packagist, zusätzlich CVSS-Werte. Für AddOns ohne Nutzen (nicht auf Packagist, keine Zuordnung). Nicht vor 1.0.0 (Stand 06.12.2026).

## Veröffentlichung
- Autor: Heiko Fritsch; Lizenz MIT (wie REDAXO selbst und im FOR-Umfeld üblich).
- GitHub: https://github.com/heifri/security_update_notifier. Installer: Betas bislang von Hand hochgeladen, weil die Schnittstelle `/de/ws/packages/<key>/` für dieses AddOn (noch) 404 liefert und die FOR-Installer-Action daran scheitert.

## Eingaben von außen begrenzen
- Packagist: Antwort höchstens 1 MB (entpackt), leere Antwort = Warnung, Timeout 10 s.
- Beschreibungen werden schon beim Einlesen (`Domain/InstallerData`) repariert (ungültiges UTF-8) und begrenzt, damit jeder Verarbeitungsschritt mit einem beherrschbaren Text arbeitet. Vorher konnte ein einziges kaputtes Byte die ganze Beschreibung still zu „kein Befund“ machen (externe Prüfung SUN-13).
- Detector: Beschreibung höchstens 64 KB, Zeile höchstens 2.000 Zeichen; PCRE-Fehler zählen als „kein Treffer“. Gekürzte oder nicht vollständig auswertbare Texte werden als Hinweis gemeldet („nur teilweise auswertbar“). Größte echte Beschreibung heute ≈ 20 KB, nur eine Zeile im Bestand > 2.000 Zeichen, Einstufung unverändert.
- Installer-Webservice: liest REDAXO selbst ohne Größengrenze (`getBody()`), nicht beeinflussbar. Absicherung: Bricht ein Lauf hart ab (Speicher-/Zeitlimit), erkennt der nächste das an der Marke `run_started` (älter als 30 min) und wertet es als Fehler – inklusive Warn-Mail nach 3 Tagen.
- Ausgegebene Texte von außen (Belege aus Changelogs, Advisory-Titel): zuerst HTML/XML-Tags entfernen (auch kodierte und doppelt kodierte, `<script>`/`<style>` samt Inhalt; Vergleiche wie „PHP < 8.3“ bleiben), dann eine Positivliste (`Domain/TextSanitizer`): druckbares ASCII + druckbarer Teil von ISO 8859-1 + wenige Satzzeichen aus Windows-1252 (– — „ “ ” ‚ ‘ ’ … • €). Alles andere fällt weg (Steuer-, Richtungs-, Nullbreiten-Zeichen, Emojis, andere Schriften). Paketnamen/Versionen nur `A–Z a–z 0–9 . _ + -`, Links nur `https://`. Der Detector arbeitet auf dem Originaltext.

## Injection – Prüfstand (05.12.2026)
- SQL: nur zwei feste Abfragen, ein Wert gebunden; keine Fremddaten in SQL.
- Backend: jede Ausgabe maskiert (rex_escape bzw. maskierende i18n), zusätzlich Tag-Entfernung + Positivliste; Links nur https.
- Kein eval/include/unserialize/Shell; keine Pfade aus Fremddaten; Muster fest im Code.
- Mail: Empfänger per FILTER_VALIDATE_EMAIL, Betreff ohne Fremddaten, reiner Text.
- Formulare: POST + CSRF, nur Admins; Einstellungen beim Lesen gegen feste Listen geprüft.
- Nachgeschärft: Fehlermeldungen (können Text von redaxo.org enthalten) vor dem Speichern/Mailen bereinigt; Konsolenausgabe mit OutputFormatter::escape; Begründungen für Ausschlüsse bereinigt.
