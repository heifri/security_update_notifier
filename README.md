# Sicherheitsupdate-Benachrichtigung

REDAXO-AddOn, das die installierten AddOns und den Core auf verfügbare Updates mit
Sicherheitsfixes prüft und per E-Mail darüber informiert.

> **Status:** Beta. Getestet mit REDAXO 5.18 (PHP 8.3) und 5.21 (PHP 8.4/8.5).

## Was es tut

- Prüft über den REDAXO-Installer alle **installierten** AddOns (auch deaktivierte) und den Core.
  Bloß heruntergeladene AddOns werden nicht geprüft.
- Wertet **alle Versionen** zwischen installierter und neuester aus – ein Sicherheitsfix in einer
  Zwischenversion wird also auch dann erkannt, wenn die neueste Version nichts dazu sagt.
  Gibt es eine noch neuere Version, nennt die Meldung sie mit („neueste: …“): Ältere Stände werden
  oft nicht weitergepflegt.
- Stuft jede Update-Version ein:
  - **gekennzeichnet** – der Autor nennt einen Sicherheitsfix ausdrücklich
    (Überschrift „Security“/„Sicherheit“, „Sicherheitslücke geschlossen“, CVE-/GHSA-Kennung …)
  - **Verdacht** – ein Fix einer Lückenart (CSRF, XSS, SQL-Injection …) oder eine Härtung,
    aber nicht ausdrücklich als Sicherheitsfix benannt
- Für den Core zusätzlich: Sicherheitsmeldungen (Advisories) von Packagist mit Einstufung.
- Schickt **eine Sammel-E-Mail** mit allen offenen Befunden – in der Systemsprache der Installation.

## Einrichtung

1. AddOn installieren. Voraussetzungen: PHP ab 8.3, REDAXO ab 5.18 (nicht REDAXO 6),
   AddOns `install` (ab 2.12.1) und `phpmailer` (ab 2.14). Optional: `cronjob` (getestet ab 2.11.0).
2. **PHPMailer einrichten**, falls noch nicht geschehen – ohne funktionierenden Mailversand keine Meldungen.
3. **Regelmäßige Prüfung einrichten** – ohne das prüft das AddOn nie von selbst:
   - **mit dem Cronjob-AddOn:** neuen Cronjob vom Typ „Sicherheitsupdates prüfen“ anlegen,
     Intervall **täglich**, Umgebung **Backend** oder **Script** (bei „Frontend“ wartet unter
     Umständen ein Besucher, bis die Abfrage durch ist). Die Übersichtsseite zeigt, ob ein Cronjob
     eingerichtet ist, und verlinkt das Anlegen.
   - **oder per System-Cron:** `php redaxo/bin/console security_update_notifier:check`
4. Unter **Sicherheitsupdates? → Einstellungen** prüfen, wer benachrichtigt wird.

## Einstellungen

| Einstellung | Bedeutung | Standard |
|---|---|---|
| Erinnerung an offene Befunde | einmalig, täglich oder wöchentlich. **Neue Befunde werden immer sofort gemeldet.** | wöchentlich |
| Empfänger | E-Mail-Adresse für Fehler (System), Administratoren oder beide. Ist die gewählte Quelle leer, wird auf die andere ausgewichen. | Fehler-Adresse |
| Melden ab | „Verdacht“ oder nur gekennzeichnete Sicherheitsfixes | Verdacht |

## Ausnahmen

Auf der Übersicht lässt sich jeder Befund ausschließen, wahlweise mit Begründung:

- **Version ausschließen** – endet von selbst, sobald eine neuere Version mit Sicherheitsbezug erscheint.
- **Ganzes Paket ausschließen** – gilt dauerhaft.

Alle Ausschlüsse stehen unter **Ausnahmen** und lassen sich dort aufheben.

## Konsole

```
php redaxo/bin/console security_update_notifier:check            # normaler Lauf
php redaxo/bin/console security_update_notifier:check --dry-run  # nur anzeigen, nichts senden oder speichern
php redaxo/bin/console security_update_notifier:check --force    # E-Mail auch senden, wenn nichts fällig ist
```

Auch ein Probelauf (`--dry-run`) holt frische Daten vom REDAXO-Installer (und leert dafür dessen
Zwischenspeicher), versendet aber keine E-Mail und ändert nichts am gespeicherten Zustand des AddOns.

## Wenn etwas ausfällt

- **redaxo.org nicht erreichbar:** Der Lauf meldet einen Fehler (Übersicht, Systemlog, Cronjob-Log).
  Dauert der Ausfall länger als **3 Tage**, geht höchstens einmal täglich eine Warn-Mail an die Empfänger.
- **Daten offensichtlich unbrauchbar** (leer, unbekanntes Format): wird wie ein Ausfall behandelt –
  damit ein Formatwechsel nicht wie „alles aktuell“ aussieht. Kleinere Änderungen am Format
  (neue oder fehlende Nebenfelder) stören dagegen nicht.
- **Packagist nicht erreichbar:** nur ein Hinweis; die zuletzt geholten Advisories gelten weiter,
  die übrigen Core-Befunde kommen ohnehin aus den Changelogs.
- **Mailversand fehlgeschlagen:** Die Befunde gelten als nicht gemeldet; der nächste Lauf versucht es erneut.
- **Rückmeldung an Cronjob und Konsole:** Teilausfall oder gescheiterter Mailversand gelten als Fehlschlag
  (Cronjob-Log, Exit-Code 1). Reine Hinweise, etwa ein Packagist-Ausfall, nicht.
- **Zwei Prüfungen gleichzeitig** (z. B. Cronjob und Klick auf „Jetzt prüfen“): Die zweite wird übersprungen.
- **Befunde, aber keine Empfänger:** gilt als Fehlschlag (die Meldung erreicht niemanden).
- **Hinweise** des letzten Laufs (z. B. nur teilweise auswertbare Changelogs) stehen dauerhaft in der Übersicht.

## Grenzen

Das AddOn ist ein **Sicherheitsnetz, keine Garantie**. Es erkennt nur, was in den
Versionsbeschreibungen steht. Verschweigt ein Autor einen Sicherheitsfix, sieht ihn auch dieses
AddOn nicht. Umgekehrt kann die Stufe „Verdacht“ gelegentlich anschlagen, ohne dass eine Lücke
geschlossen wurde.

Ob ein Update mit der installierten REDAXO- oder PHP-Version verträglich ist, liefert der
Installer nicht mit – das zeigt sich erst beim Einspielen.

## Entwicklung

Die Fachlogik (`lib/Domain/`) ist reines PHP ohne REDAXO-Abhängigkeit und wird mit PHPUnit
getestet, u. a. gegen 52 echte, von Hand eingestufte Versionsbeschreibungen
(`tests/fixtures/detector_cases.json`). Die Anbindung an REDAXO steckt in `lib/Redaxo/`.
Entscheidungen und ihre Gründe: `docs/ENTSCHEIDUNGEN.md`.

```
composer install                   # installiert nach tools/vendor
tools/vendor/bin/phpunit
tools/vendor/bin/phpstan analyse
```

Ohne lokales PHP geht es auch mit Docker, z. B.
`docker run --rm -v "$PWD":/app -w /app composer:2 tools/vendor/bin/phpunit`.

## English

REDAXO add-on that checks installed add-ons and the core for available updates containing
security fixes and notifies administrators by e-mail (one summary mail, configurable reminders,
per-version or per-package exclusions). Set up a daily cronjob of type "Check for security updates"
or run `php redaxo/bin/console security_update_notifier:check` from a system cron.

## Lizenz

MIT, siehe [LICENSE.md](LICENSE.md). Autor: Heiko Fritsch.
