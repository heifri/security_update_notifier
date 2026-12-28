# Prüfset für den Detector – zur Durchsicht

Quelle: `dump-20261205-051031.json` · 52 Fälle, dazu nachträglich ergänzte

| Erwartet | Bedeutung |
|---|---|
| `declared` | Autor kennzeichnet ausdrücklich einen Sicherheitsfix (Überschrift, Security-Fix, Sicherheitslücke/Schwachstelle geschlossen/behoben, CVE/GHSA) |
| `suspected` | Fix einer Lückenart (CSRF, XSS, SQL-Injection …), aber nicht als Sicherheitsfix benannt |
| `none` | kein Sicherheitsfix – auch wenn Sicherheitsvokabular vorkommt |

**Regeln:**

- 'Hardening'/'Härtung' als Überschrift oder zusammen mit einem Sicherheitsobjekt (Escaping, SQL, Token, API, Validierung, CSRF) => suspected.
- 'gehärtet' allein bei Robustheit (Warnungen, Initialisierung, Eingabefehler) => none.
- Fehler in einem Schutzmechanismus (CSRF-, Spamschutz) behoben => suspected.
- Rechte-/Berechtigungsprüfung korrigiert oder verschärft => suspected.
- 'security'-Updates von Abhängigkeiten, auch Entwicklungs-Abhängigkeiten => suspected (nicht declared, weil nicht der eigene Code betroffen ist).

### core@5.21.2 → `declared`

*Abschnitt '### Security' (Core-Format)*

> …REDAXO-Core 5.21.2 – 29.06.2026
 ---------------------------
 
 ### Security
 
 * `rex_list`: Sortier-Spalte wurde nicht validiert gegen die aktivierten sortierbaren Spalten (gemeldet von @de3erve-hunter) (@de3erve-hunter, @gharlan)
 
 ### Bugfixes
 
 * JS: `scrollToAnchor` r…

### core@5.21.4 → `declared`

*'### Security' mit GHSA-Kennung, Fix in Systemaddons*

> …REDAXO-Core 5.21.4 – 03.08.2026
 ---------------------------
 
 ### Security
 
 Dieses Release behebt Sicherheitslücken in den Addons `mediapool`, `metainfo` und `structure`. Ein Update wird allen Installationen empfohlen, Details stehen in den Changelogs der jeweiligen Addon…

### core@5.21.5 → `declared`

*'### Security' mit GHSA-Kennung*

> …REDAXO-Core 5.21.5 – 06.10.2026
 ---------------------------
 
 ### Security
 
 * Package-API (`rex_api_package`) prüfte nicht, ob der Benutzer Admin ist; dadurch konnten Benutzer, denen in der laufenden Session die Admin-Rechte entzogen wurden, weiterhin Addons installieren,…

### quick_navigation@9.3.1 → `declared`

*deutsche Überschrift '### Sicherheit:'*

> …sperrt, brach die Suche ab. Die Aufrufe sind entfernt; sie schrieben außerdem Suchbegriffe und SQL ins Server-Log.  ### Sicherheit: Medien-Live-Suche maskiert alle Werte - Titel, Dateinamen und Meldungen werden maskiert; Titel mit `'`, `"` oder `<` brechen die Trefferliste nicht mehr. - „Übernehmen“ arbeitet mit `data`-Attribute…

### consent_manager@4.5.6 → `declared`

*'SECURITY UPDATE – Dringend aktualisieren', Stored XSS*

> …## 🚨 SECURITY UPDATE - Dringend aktualisieren und upgraden!  Diese Version behebt eine **kritische Stored XSS-Schwachstelle**, die von Telekom Security gemeldet wurde. Die Schwachstelle existierte seit der ersten…

### media_manager@2.5.6 → `declared`

*'### Security', Sicherheitslücke (Path Traversal) geschlossen*

> …Version 2.5.6 – 10.07.2018
 --------------------------
 
 ### Security
 
 * Kritische Sicherheitslücke (Path Traversal) geschlossen (gemeldet von Matthias Niedung, https://hackerwerkstatt.com) (@gharlan)
 
 ### Bugfixes
 
 * Es wurden unnötig Cache-Dateien erstellt, auc…

### github_installer@1.6.0 → `declared`

*englische Überschrift '### Security', SQL injection fixed*

> …### Security - Fixed a SQL injection via the unvalidated `type` request parameter on the upload page - Added CSRF protection (`rex_csrf_token`) to all state-changing actions: settings, repositories, modules, temp…

### ffmpeg@5.0.0 → `declared`

*'### Sicherheit' mit CSRF-Lücke*

> …, `Presets::command()`, `Presets::settings()` statt dessen). - Die API `ffmpeg_convert` ist nur noch im Backend und mit CSRF-Token erreichbar (siehe Sicherheit). Eigene Aufrufe aus dem Backend brauchen `rex.ffmpeg_api` bzw. `Converter::getUrlParams()`; `Converter::startOverwriteJob()`/`pollJob()` (MediaPlace) bleiben unver…

### adminer@4.0.1 → `declared`

*GHSA-Kennungen der mitgelieferten Bibliothek*

> …## Vendor-Update: Adminer 6.0.1 → 6.0.2  Upstream security fixes in this release: - Verify all parts of the server name before connecting (GHSA-rwxg-xph9-82cj) - Sanitize the connection id returned by the server (GHSA-7c5h-q78c-fpxx, XSS) - Print only errors…

### phpmailer@2.10.1 → `declared`

*'### Security', Security-Fix der mitgelieferten Bibliothek*

> …### Security
 
 * Update auf PHPMailer 6.4.1, inklusive Security-Fix: https://github.com/PHPMailer/PHPMailer/releases/tag/v6.4.1
 
 ### Bugfixes
 
 * Einstellungen-Seite:
     - `SMTPDebug`-Schalter wird von PHPM…

### download@1.0.1 → `declared`

*Fließtext 'potentielle Sicherheitslücke geschlossen'*

> …• Eine potentielle Sicherheitslücke geschlossen, bitte unbedingt updaten. (Kein Breaking-Change)
 • Weitere Sprachen hinzugefügt…

### be_password@3.0.0 → `declared`

*Fließtext 'Potenzielle Sicherheitslücken wurden geschlossen'*

> …Technisch runderneuerte und zukunftsfähige Version, möglich gemacht von @christophboecker 👏 und @skerbis 👏. Potenzielle Sicherheitslücken wurden geschlossen, das Upgrade wird empfohlen.
 
 ## What's Changed
 * uses: actions/checkout@v3 by @alxndr-w in https://github.com/FriendsOfREDAXO/be_password/pull/29
 * Add comprehensive Gi…

### demo_community@4.1.1 → `declared`

*'Security-Fix', Schwachstelle gemeldet*

> …## 4.1.1 – 18.06.2023
 
 **Achtung** Security-Fix für die Community-Demo
 
 Die Schwachstelle wurde uns von Tim Conrad gemeldet @Tim-Conrad. Vielen Dank dafür!
 
 ### Bugfixes
 
 * Die Benutzerdaten wurden bei der Ausgabe auf der Website nicht e…

### feeds@6.2.0 → `declared`

*'SQL-Injection-Schwachstellen behoben' (unter 'Performance'!)*

> …ellungen**: Neue Settings-Seite für HTTP-Timeouts, Media-Größen und Log-Level
 - **Granulare Berechtigungen**: Separate Rechte für Streams-Verwaltung (`feeds[streams]`) und Einträge-Bearbeitung (`feeds[items]`)
 - **Medien-Lightbox**: Klickbare Thumbnails öffnen Original-Bilder in Lightbox-Overlay
 
 ### Verbesserungen
 
 -…

### adminer@4.0.5 → `declared`

*'u. a. Sicherheitsfix' in Klammern beim Vendor-Update*

> …* Vendor-Update 6.2.0 → 6.3.0 (u. a. Sicherheitsfix: die CSRF-Prüfung wird nicht mehr übersprungen, wenn Login-Daten mitgeschickt werden – Regression aus 6.0.1; neue Suche nach Tabellen und Datenbanken per Strg+K bzw. ⌘K; lange JSON-Werte werden b…

### media_srcset@2.2.1 → `declared`

*knapp: 'Security Fixes … possible XSS'*

> …Security Fixes @alexwenz 
 Fixed some possible XSS…

### myevents@2.2.2 → `declared`

*nur drei Wörter: 'fix security issue'*

> …fix security issue…

### ycom@4.4.2 → `declared`

*Aufzählungspunkt 'Security Issues in php-saml und xmlseclibs' (Bibliothek, ohne Überschrift) – ausdrücklich benannt*

> …---------
 
 * Umbau der Statuswerte eines Users. Nun in der Klasse verfügbar. Danke alxndr-w
 * Composer aktualisiert. Security Issues in php-saml und xmlseclibs
 * Cookie Laufzeit nun auf 0 Sekunden/Deaktivierbar möglich…

### d2u_news@1.2.1 → `suspected`

*'CSRF-Schutz … ergaenzt' (Umlaute als ue/ae)*

> …öschen von News kann ein verlinkter REDAXO-Artikel nach zusätzlicher Bestätigung ebenfalls gelöscht werden.
 * Backend: CSRF-Schutz fuer Speichern-, Loesch- und Statusaktionen der Newsverwaltung ergaenzt.
 * Backend: CSRF-Schutz fuer Modul-Installation, -Update und -Deinstallation auf der Setup-Seite ergaenzt.
 * Security:…

### d2u_linkbox@1.6.3 → `suspected`

*'Verhindert SQL-Injection'*

> …<code>pages/settings.settings.php</code> und <code>pages/settings.setup.php</code> (kein <code>require</code> mehr).
 * Security/Bugfix: Die <code>save()</code>-Methode in <code>lib/Linkbox.php</code> verwendet jetzt durchgaengig gebundene Parameter statt SQL-String-Konkatenation (u. a. <code>link_type</code>, <code>document</…

### activity_log@1.0.0-beta1 → `suspected`

*'XSS-Fixes in EP-Handlern' (Beta)*

> …lich.  ## Bugfixes  - `clang_id` Undefined array key (#46) - `rex_sql_exception` beim Löschen von Artikeln/Kategorien - XSS-Fixes in EP-Handlern - `TypeError` in PHPUnit mit BC-Stub (`?static` → `?self`)  ---  ## 🧪 Bitte in der Beta testen  - [ ] Bestehenden Code mit alten Klassennamen (`rex_activity` etc.) – funktioniert…

### hyphenator@2.0.0 → `suspected`

*'CSRF-Schutz beim Speichern der Konfiguration ergänzt'*

> …üsse.
 - Verbesserte Eingabevalidierung:
   - `leftMin` auf 1-10.
   - `rightMin` auf 1-10.
   - `wordMin` auf 2-50.
 - CSRF-Schutz beim Speichern der Konfiguration ergänzt.
 
 ### Stabilität und Kompatibilität
 
 - Deprecation-Fixes für PHP 8.4:
   - Null-sichere Verarbeitung von DOM-Attributwerten (`trim`/`strtolower`-Wa…

### live_preview@1.0.9 → `suspected`

*'CSRF-Schutz für Toggle-API'*

> …- **Rechteprüfung für Zielartikel ergänzt**: `LivePreviewUrlApi` prüft nun zusätzlich zur Backend-Authentifizierung auch die Berechtigungen für den angefragten Artikel und die Sprache:
 	- `clang`-Recht des Nut…

### bloecks@1.3.15 → `suspected`

*'CSRF-Problematik gelöst' (Tabellenformat)*

> …1.3.15      REDAXO Mindestversion auf 5.5 angehoben, 
 da die in 566f2c7 verwendete klasse rex_csrf_token erst seit redsaxo 5.5.0 existiert
 ------------------------------------------------------------------------
 Folgende Versionen wurden deshalb offline gestellt
 1.3.14	5.x	- Traducción en caste…

### issue_tracker@1.4.1 → `suspected`

*'SQL-Injection-Schutz: Whitelist-Validierung hinzugefügt'*

> …htigt (fehlte vorher) - **Deaktivierte Benutzer** werden bei Benachrichtigungen korrekt ausgeschlossen (status = 1) - **SQL-Injection-Schutz**: Whitelist-Validierung für Notification-Typ hinzugefügt  Vollständiger Changelog: https://github.com/FriendsOfREDAXO/issue_tracker/blob/main/CHANGELOG.md…

### jira_knowledgebase_sync@1.1.0-dev-2025-11-27 → `suspected`

*englisch 'XSS sanitization' in PR-Liste*

> ….4 Dom\HTMLDocument API by @Copilot in https://github.com/ropaweb/jira_knowledgebase_sync/pull/22
 * Add curl timeouts, XSS sanitization, and fix cursor parsing in Sync.php by @Copilot in https://github.com/ropaweb/jira_knowledgebase_sync/pull/24
 * Rename fragment files from first/second to category/question by @Copilot…

### avcal@3.0.0 → `suspected`

*'parametrisiert (kein SQL-Injection-Risiko)'*

> …modernem PHP 8.2 (`DateTimeImmutable`, `match`, Named Arguments)
 - Datenbankabfragen durchgehend parametrisiert (kein SQL-Injection-Risiko)
 - DB-Schema-Erstellung von `boot.php` in `install.php` verschoben (Anti-Pattern beseitigt)
 - Buchungszustands-Visualisierung von GIF-Bildern auf CSS-Gradienten mit Custom Properties umgeste…

### media_manager_plus@2.2.1 → `suspected`

*Bibliothek aktualisiert, nur '(XSS)' als Hinweis*

> …1
 
 Neue Lazysizes version (5.3.2) und Bug fixing
 
 > **Important:** Lazysizes von Version 4.0.0 auf 5.3.2 geupdatet (XSS), weitere Infos hier: https://snyk.io/test/npm/lazysizes/4.0.0
 
 ## What's new
 
 * mmp::getLazyLoad() als neue Funktion zum einbetten der lazsysizes Library
 
 ## Changes
 
 * lazysizes.min-5.3.2.j…

### d2u_guestbook@1.0.12 → `suspected`

*'Fehler im Spamschutz und CSRF Schutz behoben' – Fehler im Schutzmechanismus zählt als Befund*

> …- Modul "60-1 D2U Guestbook - Gästebuch mit Bootstrap 4 Tabs": Fehler im Spamschutz und CSRF Schutz behoben.
 - Modul "60-3 D2U Guestbook - Gästebuch ohne Tabs": Fehler im Spamschutz und CSRF Schutz behoben.…

### api@1.2 → `suspected`

*Überschrift '### Hardening': Content-Disposition korrekt escaped (Achtung: 'CRUD-Lücken' meint Testlücken)*

> …erhafte EP-Listener - Output-Buffering-Probleme im Dashboard behoben - `curl_close`-Deprecation aus Tests entfernt  ### Hardening / Aufräumen - `per_page` mit Maximal-Cap - `Content-Disposition` korrekt escaped - Refactor: `new Response(json_encode(...))` → `new JsonResponse(...)` (#18)  ### Tests - Backend-Admin-CRUD-Lücken na…

### upkeep@3.1.2 → `none`

*Funktion: neue Erkennungs-Signaturen für SQL-Injection*

> …- Intrusion Prevention: neue Signaturen für SQL-Injection in der Adresse, die bisher nicht erkannt wurden, weil sie ohne `SELECT … FROM` bzw. `UNION SELECT` auskommen:   - fehlerbasiert (`EXTRACTVALUE(…)`, `UPDATEXML(…)`), Zeichen-Verkettung (`CHR(113)\|\|…`,…

### upkeep@3.2.0 → `none`

*Sperrlogik hinter Proxy korrigiert (Verfügbarkeit, keine Lücke)*

> …- Hinter einem CDN oder Proxy sperrte Upkeep den Proxy und damit alle Besucher, solange dessen Adresse nicht unter „Vertrauenswürdige Proxys“ eingetragen war: Alle Anfragen kamen scheinbar von wenigen Adressen, schon wenige Treffer oder das Anfragelimit lösten eine Sperre aus, und niemand konnte sic…

### rexstan@1.0.51 → `none`

*Funktion: 'detect possible sql injections'*

> …## What's Changed
 * detect possible sql injections by @staabm in https://github.com/FriendsOfREDAXO/rexstan/pull/155
 * support `array_map` based escaping by @staabm in https://github.com/FriendsOfREDAXO/rexstan/pull/162
 * rexstan tip: "Wie mit dem…

### rexstan@3.0.38 → `none`

*nur Dependabot-Bumps*

> …## What's Changed
 * Bump phpstan/phpstan from 2.3.5 to 2.3.7 by @dependabot[bot] in https://github.com/FriendsOfREDAXO/rexstan/pull/1109
 * Bump staabm/phpstan-dba from 0.5.3 to 0.5.4 by @dependabot[bot] in https://github.com/FriendsOfREDAXO/rexstan/pull/1103
 * Bump phpstan/phpstan-phpunit from 2.…

### consent_manager@5.7.0 → `none`

*'Sicherheits-Feature' = neue Funktion (Dry-Run)*

> …un direkt in den jeweiligen Übersichtslisten (Dienste, Gruppen, Texte) – kein Umweg über die Settings nötig.
     *   **Sicherheits-Feature:** Ein erfolgreicher „Dry-Run“ ist nun zwingend erforderlich, bevor Änderungen angewendet werden können. Der „Apply“-Button ist bis zur Prüfung deaktiviert.
     *   **Transparenz:** Der Dia…

### massif_media@1.0.9 → `none`

*'Tab Sicherheit & Cache' = Name einer Einstellungsseite*

> …itorContentScanner::scan()` läuft jetzt zusätzlich über block_peeks `BLOCK_PEEK_OUTPUT`-Extension-Point (vor der srcdoc-Maskierung). - **„Metadata TTL" und „Sentinel TTL" (Tab Sicherheit & Cache) sind jetzt tatsächlich wirksam** — vorher inerte Formularfelder ohne Consumer. Neue `Config::metadataTtlSeconds()` / `sentinelTtlSe…

### cropper@3.0.7 → `none`

*'Null-Sicherheitsprobleme' = Typsicherheit*

> …_Image, damit Vendor-Code sauber von Addon-Code getrennt bleibt.
 - Optionaler Kompaktmodus fuer die Werkzeugleiste als rechte Overlay-Sidebar in der Buehne (inkl. Toggle-Button und integriertem Close-Button).
 - Neue direkte `Fit`-Aktion in der Werkzeugleiste (`fitImage`), um das Bild wieder auf die Buehne einzupassen.
 - N…

### multinewsletter@3.2.0 → `none`

*'zur Sicherheit decodiert' = Redewendung*

> …er kodiert und manche Mailprogramme konnten die Bilder dann nicht mehr laden. Jetzt werden alle "&" vor dem Versand zur Sicherheit decodiert.…

### multinewsletter@3.8.2 → `none`

*Bugfix: 'CSRF-Token ungueltig' fälschlich angezeigt*

> …* Bugfix: Beim Aufruf des Reiters "Import" wurde faelschlicherweise die Meldung "CSRF-Token ungueltig" angezeigt, obwohl noch kein Formular abgesendet wurde. Die Pruefung greift jetzt nur noch bei einem tatsaechlichen Import.
 * Bugfix: Betreff und Absendername in der Archivliste wurd…

### d2u_linkbox@1.6.4 → `none`

*Bugfix: Links führten zu einem CSRF-Fehler*

> …Paket ausgeliefert.
 Bugfix: Der Online/Offline-Umschalter sowie der Löschen-Link in der Linkbox-Liste führten zu einem CSRF-Fehler, weil die Links kein CSRF-Token enthielten. Beide Links hängen das Token jetzt an (analog zu den Prioritäts-Buttons).
 * Bugfix: Modul 24-2 (BS4) gab eine im Überschrift-Feld hinterlegte einfa…

### metainfo_lang_fields@1.0.9 → `none`

*'XSS-Audit: alles bereits sauber escaped' = nichts gefunden*

> …ut-Parsing nutzt jetzt dieselbe Logik wie Metainfo selbst, wiederholte JSON-Normalisierung pro Request wird gecacht - 🔒 XSS-Audit durchgeführt: alles bereits sauber escaped, ohne CKE5/WYSIWYG-Inhalte zu zerstören  Volle Details im [CHANGELOG](https://github.com/FriendsOfREDAXO/metainfo_lang_fields/blob/main/README.md#chan…

### base_quality_check@2.0.0-beta1 → `none`

*'Prüfungen für … Sicherheit' = Funktion*

> …e und Änderungsprotokoll, eigene Prüfpunkte sowie aktualisierte Prüfungen für Barrierefreiheit, SEO, Favicons, JSON-LD, Sicherheit und Livegang. Die Checkliste ist bewusst kompakt gehalten und soll die abschließende Qualitätskontrolle einer normalen Website in höchstens etwa zwei Stunden ermöglichen.…

### core@5.21.3 → `none`

*Core-Release ohne Security-Abschnitt*

> …Deprecated-Meldung unter PHP 8.5, wenn der `list`-Parameter gesetzt war, aber kein `sort`-Parameter (@tbaddade)
 * `rex_escape`: Deprecated-Meldung unter PHP 8.4 bei Mehrbyte-Zeichen im Modus `html_attr` (@tbaddade)
 
 
 be_style 3.8.2 – 31.07.2026
 --------------------------
 
 ### Security
 
 * Customizer: Fehlende CSRF-P…

### yform@5.0.1 → `none`

*schlichter Fix ohne Bezug*

> …Version 5.0.1 – 15.07.2025
 --------------------------
 
 ### Korrektur
 
 * PlugIn-Ordner wird nun komplett gelöscht.…

### rexstan@3.0.33 → `none`

*ein einzelner Dependabot-Bump*

> …## What's Changed
 * Bump phpstan/phpstan from 2.2.14 to 2.2.15 by @dependabot[bot] in https://github.com/FriendsOfREDAXO/rexstan/pull/1074
 
 
 **Full Changelog**: https://github.com/FriendsOfREDAXO/rexstan/compare/3.0.32...3.0.33…

### quick_navigation@9.2.2 → `suspected`

*Rechteprüfung korrigiert/verschärft – Berechtigungsfix zählt als Befund*

> …### Fix: YForm-Tabellenrechte in Button und Live-Suche (#213)  - Tabellen erscheinen nur noch mit explizitem Ansehen- (`yform_manager_table_view`) oder Bearbeiten-Recht (`yform_manager_table_edit`); bisher wurde nur das Bearbeite…

### block_peek@1.4.1 → `suspected`

*'security patches' in Entwicklungs-Abhängigkeiten, Assets neu gebaut – zählt als Befund*

> …rator` constructor; typed constructor parameters
 - **chore**: bumped dev dependencies (fast-uri 3.1.5, js-yaml 4.3.1 — security patches)…

### api@1.3 → `suspected`

*Überschrift '### Hardening': Unique-Index auf Token, Ablaufdaten*

> …h, die Startsprache zu löschen, antwortet mit `409` statt `500` - Status-Übersetzung in der Token-Liste korrigiert  ### Hardening / Aufräumen - **Unique-Index** auf `api_token.token`: Ein doppelter Wert hätte den zweiten Eintrag samt Scopes unwirksam gemacht. Bestehende Duplikate brechen das Update nicht ab — der Index bleibt a…

### push_it@1.0.1 → `suspected`

*'Subscribe API gehärtet' (nur POST, Limits, Validierung) plus CSRF-Token*

> …[1.0.1] – 2026-05-28
 
 ### Security
 - Backend-Seiten für mutierende Aktionen auf POST + CSRF umgestellt (Einstellungen, Versand, Subscriptions-Delete/Reparatur).
 - Subscriptions-Aktionen im Backend von GET-Links auf sichere POST-Form…

### uppy@2.5.1 → `suspected`

*'Fallback-Mechanismus gehärtet, Token wird nicht mehr im HTML-Markup exposed'*

> …on Points**: Neue Hooks `UPPY_AUTH_CHECK` (Custom Auth Provider) und `UPPY_UPLOAD_COMPLETE` (Post-Processing).
 
 ### 🔒 Security
 - **Auth-Hierarchie**: Strikte Priorisierung implementiert: Backend User > Custom Auth (EP) > Not-Aus > YCom User > API Token.
 - **Settings UI**: Verbesserte Darstellung der Sicherheitseinstellunge…

### mblock@4.6.2 → `none`

*'Settings-Serialisierung gehärtet' = vermeidet eine PHP-Warnung (Robustheit)*

> …parameter #1`) wenn `systemId` in einzelnen Widget-HTML-Varianten noch nicht gesetzt ist.
 * **Settings-Serialisierung gehärtet**: `MBlockSettingsHelper` normalisiert Array-Werte vor dem Rendern der `data-*`-Attribute. Dadurch wird die Warnung `Array to string conversion` vermieden.…

### push_it@1.1.1 → `none`

*'gehärtete Initialisierung' = JavaScript startet zuverlässiger (Robustheit)*

> …rn“ verweist wieder auf `push_it/settings`.
 - Schnellvorlagen auf der Send-Seite funktionieren jetzt zuverlässig durch gehärtete Initialisierung (`DOMContentLoaded`, natives `rex:ready`, jQuery `rex:ready`) und idempotente Bindung.
 - Backend-Opt-in-Hinweis blockiert keine arbeitsintensiven Seiten mehr (`push_it/send`, `push_…

### mform@10.2.2 → `suspected` (nachgetragen 28.12.2026)

*Rechte-Korrektur und XSS-Härtung, nicht als Sicherheitsfix benannt*

> …Wartungsrelease. Update von 10.2.0 ohne Datenmigration, keine Breaking Changes. Ein Update wird empfohlen. Enthält alle Änderungen der zurückgezogenen Version 10.2.1. ### Verbessert - **Backend-Schnittstellen vereinheitlicht:** Linknamen-Anzeige, Barrierefreiheits-Prüfung und For…
