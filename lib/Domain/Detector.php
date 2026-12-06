<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Domain;

/**
 * Stuft die Beschreibung einer Update-Version ein: declared, suspected oder none.
 *
 * Arbeitet zeilenweise. Entwickelt und geprüft gegen tests/fixtures/detector_cases.json
 * (echte Versionsbeschreibungen aus dem REDAXO-Installer). Regeln nur zusammen mit dem
 * Prüfset ändern.
 */
final class Detector
{
    // (*UCP): \w, \b und \s verhalten sich auch bei Umlauten wie erwartet.
    private const string PREFIX = '/(*UCP)';
    private const string FLAGS = '/imu';

    // --- declared ---------------------------------------------------------
    private const string HEADING = '^\s*#{1,6}\s*[^\w\n]*\s*(security|sicherheit)\b';
    private const string LABEL = '^\s*(<li>)?\s*[-*•]?\s*\**[^\w\n]*\s*(\w+/)?(security|sicherheit)\b(?![-_.])\**\s*(/\s*bugfix)?\s*(:|\*\*:|\s+(xss|csrf|sql)|\s*<code>)';
    private const string ID = '\b(cve-\d{4}-\d{3,}|ghsa(-[0-9a-z]{4}){3})\b';
    private const string PHRASE = 'security[- ]?(fix|update|release|patch|issue|vulnerabilit|advisor)|(?<![\w-])sicherheits[- ]?(fix|update|release|lücke|luecke|problem|korrektur|patch)|sicherheitsl(ü|ue)cke|vulnerabilit|schwachstelle';
    private const string DEV_DEPENDENCY = 'dev[- ]?dependenc|devdependenc|entwicklungs-?abh';
    private const string FUTURE = '(zukünftig|künftig|future)\w*\s+\w*\s*sicherheits';

    // --- suspected --------------------------------------------------------
    private const string TERM = '(csrf(?![-_ ]?(token|fehler|geschützt|geschuetzt))|xss|cross.?site|sql.?injection|path.?traversal|\brce\b|remote code|header.?injection|escap\w*|maskier\w*|sanitiz\w*|sanitis\w*)';
    private const string VERB = '\b(ergänzt|ergaenzt|hinzugefügt|hinzugefuegt|behoben|gelöst|geloest|geschlossen|verhindert|\bfix|fixed|gefixt|korrigiert|abgesichert|eingebaut|validier\w*|parametrisiert|prepared statement|whitelist|geupdatet|aktualisiert|updated)';
    private const string HARDENING_HEADING = '^\s*#{1,6}.*\b(hardening|härtung)\b';
    private const string HARDENING = '(gehärtet|härtung|hardening|hardened)';
    private const string SECURITY_OBJECT = 'same-origin|escap|\bsql|token|\bapi\b|validier|csrf|xss|exposed|injection';
    private const string PERMISSION_HEADING = '^\s*#{1,6}\s*fix\b.*(rechte|berechtigung|permission)';
    private const string PERMISSION_ONLY = 'nur noch (mit|bei) (\S+ ){0,3}(berechtigung|recht)';
    private const string VAGUE = 'sicherheitsverbesserung|security improvement|security alert';

    // --- Zeilen, die nie zählen (Funktionen, Audits ohne Befund, Darstellungsfehler)
    private const string IGNORE = 'doppelt\w*\s+(\S+\s+)?(escap|kodier|quot|maskier)|bereits html-kodiert|bereits sauber|already (clean|escaped)|detect\w* (possible )?sql|signatur\w* für sql';

    /** Längere Beschreibungen werden abgeschnitten (heute: wenige KB). */
    public const int MAX_DESCRIPTION_BYTES = 65536;

    /** Längere Zeilen werden abgeschnitten – schützt vor ausufernder Rückverfolgung in PCRE. */
    public const int MAX_LINE_CHARS = 2000;

    public function detect(string $description): Detection
    {
        $hits = [];
        if (strlen($description) > self::MAX_DESCRIPTION_BYTES) {
            $description = mb_strcut($description, 0, self::MAX_DESCRIPTION_BYTES, 'UTF-8');
        }
        $termVerb = '(' . self::TERM . '.*' . self::VERB . '|' . self::VERB . '.*' . self::TERM . ')';

        foreach (preg_split('/\R/u', $description) ?: [] as $line) {
            if (mb_strlen($line) > self::MAX_LINE_CHARS) {
                $line = mb_substr($line, 0, self::MAX_LINE_CHARS);
            }
            if (self::matches(self::IGNORE, $line)) {
                continue;
            }

            if (self::matches(self::HEADING, $line)) {
                $hits[] = new Hit(Level::Declared, 'heading', $line);
            } elseif (self::matches(self::LABEL, $line)) {
                $hits[] = new Hit(Level::Declared, 'label', $line);
            }
            if (self::matches(self::ID, $line)) {
                $hits[] = new Hit(Level::Declared, 'id', $line);
            }
            if (self::matches(self::PHRASE, $line) && !self::matches(self::FUTURE, $line)) {
                $hits[] = self::matches(self::DEV_DEPENDENCY, $line)
                    ? new Hit(Level::Suspected, 'phrase-dev', $line)
                    : new Hit(Level::Declared, 'phrase', $line);
            }

            if (self::matches($termVerb, $line)) {
                $hits[] = new Hit(Level::Suspected, 'term+verb', $line);
            }
            if (self::matches(self::HARDENING_HEADING, $line)) {
                $hits[] = new Hit(Level::Suspected, 'hardening-heading', $line);
            } elseif (self::matches(self::HARDENING, $line) && self::matches(self::SECURITY_OBJECT, $line)) {
                $hits[] = new Hit(Level::Suspected, 'hardening+object', $line);
            }
            if (self::matches(self::PERMISSION_HEADING, $line) || self::matches(self::PERMISSION_ONLY, $line)) {
                $hits[] = new Hit(Level::Suspected, 'permission', $line);
            }
            if (self::matches(self::VAGUE, $line)) {
                $hits[] = new Hit(Level::Suspected, 'phrase-vague', $line);
            }
        }

        $level = Level::None;
        foreach ($hits as $hit) {
            if ($hit->level->rank() > $level->rank()) {
                $level = $hit->level;
            }
        }

        return new Detection($level, $hits);
    }

    private static function matches(string $pattern, string $line): bool
    {
        // Ein PCRE-Fehler (z. B. Rückverfolgungs-Limit, kaputtes UTF-8) zählt als „kein Treffer“:
        // Eine einzelne seltsame Zeile darf nie den ganzen Prüflauf abbrechen.
        return 1 === @preg_match(self::PREFIX . str_replace('/', '\/', $pattern) . self::FLAGS, $line);
    }
}
