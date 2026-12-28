<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Tests\Domain;

use PHPUnit\Framework\TestCase;
use SecurityUpdateNotifier\Domain\Advisory;
use SecurityUpdateNotifier\Domain\Analyzer;
use SecurityUpdateNotifier\Domain\Candidate;
use SecurityUpdateNotifier\Domain\Detector;
use SecurityUpdateNotifier\Domain\Level;
use SecurityUpdateNotifier\Domain\VersionInfo;

final class AnalyzerTest extends TestCase
{
    private function analyzer(): Analyzer
    {
        return new Analyzer(new Detector(), static fn (string $a, string $b): int => version_compare($a, $b));
    }

    public function testIntermediateSecurityVersionIsFoundEvenIfNewestIsHarmless(): void
    {
        // wie ycom: Fix in 4.4.2, 4.4.3/4.4.4 ohne Sicherheitsbezug
        $candidate = new Candidate(Candidate::TYPE_ADDON, 'ycom', '4.4.1', [
            new VersionInfo('4.4.4', '* Fix foreign key constraint violation during uninstall'),
            new VersionInfo('4.4.2', '* Composer aktualisiert. Security Issues in php-saml und xmlseclibs'),
            new VersionInfo('4.4.3', '* composer.json angepasst, damit PHP 8.4 möglich ist'),
        ]);

        $finding = $this->analyzer()->analyze($candidate);

        self::assertNotNull($finding);
        self::assertSame(Level::Declared, $finding->level);
        self::assertSame('4.4.2', $finding->targetVersion);
        self::assertSame('addon:ycom@4.4.2', $finding->key());
        self::assertCount(1, $finding->reasons);
    }

    public function testNewestSecurityVersionIsTarget(): void
    {
        $candidate = new Candidate(Candidate::TYPE_ADDON, 'demo', '1.0.0', [
            new VersionInfo('1.1.0', "### Security\n* XSS behoben"),
            new VersionInfo('1.2.0', '* CSRF-Schutz ergänzt'),
        ]);

        $finding = $this->analyzer()->analyze($candidate);

        self::assertNotNull($finding);
        self::assertSame('1.2.0', $finding->targetVersion);
        self::assertSame(Level::Declared, $finding->level, 'höchste Stufe aller Zwischenversionen');
        self::assertCount(2, $finding->reasons);
    }

    public function testOlderOrEqualVersionsAreIgnored(): void
    {
        $candidate = new Candidate(Candidate::TYPE_ADDON, 'demo', '2.0.0', [
            new VersionInfo('2.0.0', '### Security'),
            new VersionInfo('1.9.0', '### Security'),
        ]);

        self::assertNull($this->analyzer()->analyze($candidate));
    }

    public function testNoSecurityRelevanceMeansNoFinding(): void
    {
        $candidate = new Candidate(Candidate::TYPE_ADDON, 'rexstan', '3.0.32', [
            new VersionInfo('3.0.33', '* Bump phpstan/phpstan from 2.2.14 to 2.2.15 by @dependabot[bot]'),
        ]);

        self::assertNull($this->analyzer()->analyze($candidate));
    }

    public function testAdvisoryMakesCoreFindingDeclared(): void
    {
        $candidate = new Candidate(Candidate::TYPE_CORE, 'redaxo', '5.21.1', [
            new VersionInfo('5.21.3', '* Bugfix ohne Bezug'),
        ]);
        $advisories = [
            new Advisory('GHSA-4f5f-j737-pm58', 'ORDER BY', 'medium', '<=5.21.1', ''),
            new Advisory('GHSA-xq4j-g85q-wf97', 'alt', 'low', '<5.21.0', ''),
        ];

        $finding = $this->analyzer()->analyze($candidate, $advisories);

        self::assertNotNull($finding);
        self::assertSame(Level::Declared, $finding->level);
        self::assertSame('5.21.3', $finding->targetVersion);
        self::assertCount(1, $finding->advisories, 'nur das Advisory, das 5.21.1 betrifft');
    }

    public function testReasonTextComesFromLineBelowGenericHeading(): void
    {
        $candidate = new Candidate(Candidate::TYPE_CORE, 'redaxo', '5.21.5', [
            new VersionInfo('5.21.6', "REDAXO-Core 5.21.6\n---\n\n### Security\n\n* Session-IDs wurden im **Klartext** ausgegeben (@gharlan)\n\n### Bugfixes\n* anderes"),
        ]);

        $finding = $this->analyzer()->analyze($candidate);

        self::assertNotNull($finding);
        self::assertSame('Session-IDs wurden im Klartext ausgegeben (@gharlan)', $finding->reasons[0]->text);
    }

    public function testReasonTextAfterColonInHeading(): void
    {
        $candidate = new Candidate(Candidate::TYPE_ADDON, 'quick_navigation', '9.2.1', [
            new VersionInfo('9.3.1', "### Sicherheit: Medien-Live-Suche maskiert alle Werte\n- Titel werden escaped"),
        ]);

        $finding = $this->analyzer()->analyze($candidate);

        self::assertNotNull($finding);
        self::assertSame('Medien-Live-Suche maskiert alle Werte', $finding->reasons[0]->text);
    }

    public function testAdvisoriesAreSortedBySeverity(): void
    {
        $candidate = new Candidate(Candidate::TYPE_CORE, 'redaxo', '5.18.0', [new VersionInfo('5.21.6', 'x')]);
        $advisories = [
            new Advisory('A-low', '', 'low', '<=5.21.1', ''),
            new Advisory('B-medium', '', 'medium', '<=5.21.1', ''),
            new Advisory('C-high', '', 'high', '<=5.20.1', ''),
            new Advisory('D-medium', '', 'medium', '<=5.21.1', ''),
            new Advisory('E-critical', '', 'critical', '<=5.21.1', ''),
        ];

        $finding = $this->analyzer()->analyze($candidate, $advisories);

        self::assertNotNull($finding);
        self::assertSame(
            ['E-critical', 'C-high', 'B-medium', 'D-medium', 'A-low'],
            array_map(static fn (Advisory $a): string => $a->id, $finding->advisories),
            'nach Schwere, bei gleicher Schwere in der Reihenfolge der Quelle',
        );
    }

    public function testAdvisoryTargetIsNewestVersionAndLatestIsNotAffected(): void
    {
        $candidate = new Candidate(Candidate::TYPE_CORE, 'redaxo', '5.21.1', [
            new VersionInfo('5.21.2', '* Bugfix'),
            new VersionInfo('5.21.6', '* Bugfix'),
        ]);

        $finding = $this->analyzer()->analyze($candidate, [new Advisory('GHSA-x', 't', 'high', '<5.21.2', '')]);

        self::assertNotNull($finding);
        self::assertSame('5.21.6', $finding->targetVersion, 'neueste Version, nicht die kleinste bereinigte');
        self::assertSame('5.21.6', $finding->latestVersion);
        self::assertFalse($finding->latestAffected);
        self::assertNull($finding->newerThanTarget());
    }

    public function testLatestVersionStillAffectedIsFlagged(): void
    {
        $candidate = new Candidate(Candidate::TYPE_CORE, 'redaxo', '5.21.1', [new VersionInfo('5.21.6', '* Bugfix')]);

        $finding = $this->analyzer()->analyze($candidate, [new Advisory('GHSA-x', 't', 'high', '<=5.21.6', '')]);

        self::assertNotNull($finding);
        self::assertTrue($finding->latestAffected);
    }

    public function testNewestVersionIsReportedWhenNewerThanSecurityFix(): void
    {
        $candidate = new Candidate(Candidate::TYPE_ADDON, 'quick_navigation', '9.3.0', [
            new VersionInfo('9.3.1', "### Sicherheit: Medien-Live-Suche maskiert alle Werte"),
            new VersionInfo('9.4.0', '* Neue Funktion'),
        ]);

        $finding = $this->analyzer()->analyze($candidate);

        self::assertNotNull($finding);
        self::assertSame('9.3.1', $finding->targetVersion);
        self::assertSame('9.4.0', $finding->newerThanTarget());
        self::assertSame('addon:quick_navigation@9.3.1', $finding->key(), 'Schlüssel und Ausschlüsse unverändert');
    }

    public function testUnknownConstraintCountsAsMatchWithWarning(): void
    {
        $candidate = new Candidate(Candidate::TYPE_CORE, 'redaxo', '5.21.1', [new VersionInfo('5.21.6', '* Bugfix')]);
        $analyzer = $this->analyzer();

        $finding = $analyzer->analyze($candidate, [new Advisory('GHSA-x', 't', 'high', '^5.18', '')]);

        self::assertNotNull($finding, 'lieber Fehlalarm als verschwiegenes Advisory');
        self::assertSame(Level::Declared, $finding->level);
        self::assertTrue($finding->latestAffected);
        self::assertCount(1, $analyzer->warnings());
        self::assertStringContainsString('GHSA-x', $analyzer->warnings()[0]);
    }

    public function testIncompleteChangelogProducesWarningAndWarningsAreReset(): void
    {
        $analyzer = $this->analyzer();
        $analyzer->analyze(new Candidate(Candidate::TYPE_ADDON, 'gross', '1.0.0', [new VersionInfo('1.1.0', str_repeat("* harmlos\n", 8000))]));
        self::assertCount(1, $analyzer->warnings());

        $analyzer->analyze(new Candidate(Candidate::TYPE_ADDON, 'klein', '1.0.0', [new VersionInfo('1.1.0', '* harmlos')]));
        self::assertSame([], $analyzer->warnings());
    }

    public function testLongReasonIsCutAroundTheTriggerWord(): void
    {
        $line = '- **Backend-Schnittstellen vereinheitlicht:** Linknamen-Anzeige, Barrierefreiheits-Prüfung und Formbuilder-Vorschau nutzen jetzt eine gemeinsame Basis mit einheitlicher Anmelde- und Rechteprüfung. Linknamen werden nur noch angezeigt, wenn die Person Rechte an der Tabelle hat.';
        $finding = $this->analyzer()->analyze(new Candidate(Candidate::TYPE_ADDON, 'mform', '10.1.1', [new VersionInfo('10.2.2', $line)]));

        self::assertNotNull($finding);
        $text = $finding->reasons[0]->text;
        self::assertStringContainsString('Anmelde- und Rechteprüfung', $text, 'der Grund für den Befund bleibt sichtbar');
        self::assertStringStartsWith('… ', $text);
        self::assertLessThanOrEqual(160, mb_strlen($text));
    }

    public function testShortReasonIsUnchanged(): void
    {
        $finding = $this->analyzer()->analyze(new Candidate(Candidate::TYPE_ADDON, 'a', '1.0.0', [new VersionInfo('1.0.1', '* XSS im Backend behoben')]));

        self::assertNotNull($finding);
        self::assertSame('XSS im Backend behoben', $finding->reasons[0]->text);
    }

    public function testLongReasonWithEarlyTriggerStartsAtTheBeginning(): void
    {
        $line = '* XSS im Backend behoben, ' . str_repeat('dazu viele weitere Worte ohne Bedeutung, ', 10);
        $finding = $this->analyzer()->analyze(new Candidate(Candidate::TYPE_ADDON, 'a', '1.0.0', [new VersionInfo('1.0.1', $line)]));

        self::assertNotNull($finding);
        self::assertStringStartsWith('XSS im Backend behoben', $finding->reasons[0]->text);
        self::assertStringEndsWith('…', $finding->reasons[0]->text);
        self::assertSame(160, mb_strlen($finding->reasons[0]->text));
    }
}
