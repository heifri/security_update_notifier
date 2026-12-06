<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Tests\Domain;

use DateTimeImmutable;
use PHPUnit\Framework\TestCase;
use SecurityUpdateNotifier\Domain\Advisory;
use SecurityUpdateNotifier\Domain\ExclusionList;
use SecurityUpdateNotifier\Domain\Finding;
use SecurityUpdateNotifier\Domain\Interval;
use SecurityUpdateNotifier\Domain\Level;
use SecurityUpdateNotifier\Domain\NotificationPlanner;
use SecurityUpdateNotifier\Domain\NotificationPolicy;

final class NotificationPlannerTest extends TestCase
{
    private static function finding(string $package, string $target, Level $level = Level::Declared): Finding
    {
        return new Finding('addon', $package, '1.0.0', $target, $level, []);
    }

    private static function planner(Interval $interval = Interval::Daily, array $exclusions = [], Level $min = Level::Suspected): NotificationPlanner
    {
        return new NotificationPlanner(new NotificationPolicy($interval), new ExclusionList($exclusions), $min);
    }

    public function testNewFindingIsDueAndGetsState(): void
    {
        $now = new DateTimeImmutable('2026-12-05 06:00');
        $plan = self::planner()->plan([self::finding('a', '1.1.0')], [], $now);

        self::assertTrue($plan->due);
        self::assertCount(1, $plan->open);
        self::assertSame(['addon:a@1.1.0' => ['first' => $now->getTimestamp(), 'last' => $now->getTimestamp(), 'level' => 'declared', 'advisories' => [], 'severities' => [], 'latest_affected' => false]], $plan->stateAfter(true));
        self::assertNull($plan->stateAfter(false)['addon:a@1.1.0']['last']);
    }

    public function testOnceMeansNoReminder(): void
    {
        $now = new DateTimeImmutable('2026-12-05 06:00');
        $state = ['addon:a@1.1.0' => ['first' => 1, 'last' => $now->modify('-30 days')->getTimestamp()]];

        self::assertFalse(self::planner(Interval::Once)->plan([self::finding('a', '1.1.0')], $state, $now)->due);
    }

    public function testNewSecurityVersionOfSamePackageIsNewFinding(): void
    {
        $now = new DateTimeImmutable('2026-12-05 06:00');
        $state = ['addon:a@1.1.0' => ['first' => 1, 'last' => $now->getTimestamp()]];

        $plan = self::planner(Interval::Once)->plan([self::finding('a', '1.2.0')], $state, $now);

        self::assertTrue($plan->due);
        self::assertArrayNotHasKey('addon:a@1.1.0', $plan->stateAfter(false), 'alter Befund ist erledigt');
    }

    public function testExclusionsAndMinLevel(): void
    {
        $now = new DateTimeImmutable('2026-12-05 06:00');
        $findings = [
            self::finding('version', '1.1.0'),
            self::finding('paket', '2.0.0'),
            self::finding('verdacht', '1.0.1', Level::Suspected),
        ];

        $plan = self::planner(Interval::Daily, ['addon:version@1.1.0', 'addon:paket@*'], Level::Declared)->plan($findings, [], $now);

        self::assertSame([], $plan->open);
        self::assertFalse($plan->due);
    }

    public function testExcludedVersionComesBackWithNewerSecurityVersion(): void
    {
        $now = new DateTimeImmutable('2026-12-05 06:00');

        $plan = self::planner(Interval::Daily, ['addon:a@1.1.0'])->plan([self::finding('a', '1.2.0')], [], $now);

        self::assertCount(1, $plan->open);
    }

    private static function coreFinding(Level $level, string ...$advisoryIds): Finding
    {
        return new Finding('core', 'redaxo', '5.21.0', '5.21.6', $level, [], array_map(
            static fn (string $id): Advisory => new Advisory($id, 'x', 'high', '<5.21.6', ''),
            $advisoryIds,
        ));
    }

    public function testEscalatedLevelIsReportedAgainEvenWithOnce(): void
    {
        $now = new DateTimeImmutable('2026-12-05 06:00');
        $state = ['addon:a@1.1.0' => ['first' => 1, 'last' => 2, 'level' => 'suspected', 'advisories' => []]];

        $plan = self::planner(Interval::Once)->plan([self::finding('a', '1.1.0', Level::Declared)], $state, $now);

        self::assertTrue($plan->due);
        self::assertSame($now->getTimestamp(), $plan->stateAfter(false)['addon:a@1.1.0']['first'], 'gilt als neuer Befund');
    }

    public function testNewAdvisoryForSameTargetIsReportedAgain(): void
    {
        $now = new DateTimeImmutable('2026-12-05 06:00');
        $state = ['core:redaxo@5.21.6' => ['first' => 1, 'last' => 2, 'level' => 'declared', 'advisories' => ['GHSA-a']]];

        $plan = self::planner(Interval::Once)->plan([self::coreFinding(Level::Declared, 'GHSA-b', 'GHSA-a')], $state, $now);

        self::assertTrue($plan->due);
        self::assertSame(['GHSA-a', 'GHSA-b'], $plan->stateAfter(false)['core:redaxo@5.21.6']['advisories']);
    }

    public function testWeakeningDoesNotTriggerAMail(): void
    {
        $now = new DateTimeImmutable('2026-12-05 06:00');
        $state = ['core:redaxo@5.21.6' => ['first' => 1, 'last' => 2, 'level' => 'declared', 'advisories' => ['GHSA-a', 'GHSA-b']]];

        $plan = self::planner(Interval::Once)->plan([self::coreFinding(Level::Declared, 'GHSA-a')], $state, $now);

        self::assertFalse($plan->due);
        self::assertSame(1, $plan->stateAfter(false)['core:redaxo@5.21.6']['first']);
    }

    public function testStateFromOlderVersionDoesNotTriggerAWave(): void
    {
        $now = new DateTimeImmutable('2026-12-05 06:00');
        $state = ['core:redaxo@5.21.6' => ['first' => 1, 'last' => 2]];

        self::assertFalse(self::planner(Interval::Once)->plan([self::coreFinding(Level::Declared, 'GHSA-a')], $state, $now)->due);
    }

    public function testHigherSeverityOfKnownAdvisoryIsReportedAgain(): void
    {
        $now = new DateTimeImmutable('2026-12-05 06:00');
        $state = ['core:redaxo@5.21.6' => ['first' => 1, 'last' => 2, 'level' => 'declared', 'advisories' => ['GHSA-a'], 'severities' => ['GHSA-a' => 2]]];

        // coreFinding() erzeugt Advisories mit Schwere "high" (Rang 3)
        self::assertTrue(self::planner(Interval::Once)->plan([self::coreFinding(Level::Declared, 'GHSA-a')], $state, $now)->due);
    }

    public function testLatestVersionNowAffectedIsReportedAgain(): void
    {
        $now = new DateTimeImmutable('2026-12-05 06:00');
        $state = ['core:redaxo@5.21.6' => ['first' => 1, 'last' => 2, 'level' => 'declared', 'advisories' => ['GHSA-a'], 'severities' => ['GHSA-a' => 3], 'latest_affected' => false]];
        $finding = new Finding('core', 'redaxo', '5.21.0', '5.21.6', Level::Declared, [], [new Advisory('GHSA-a', 'x', 'high', '<=5.21.6', '')], '5.21.6', true);

        self::assertTrue(self::planner(Interval::Once)->plan([$finding], $state, $now)->due);
    }

    public function testUnchangedFindingWithFullStateIsNotReportedAgain(): void
    {
        $now = new DateTimeImmutable('2026-12-05 06:00');
        $state = ['core:redaxo@5.21.6' => ['first' => 1, 'last' => 2, 'level' => 'declared', 'advisories' => ['GHSA-a'], 'severities' => ['GHSA-a' => 3], 'latest_affected' => false]];

        self::assertFalse(self::planner(Interval::Once)->plan([self::coreFinding(Level::Declared, 'GHSA-a')], $state, $now)->due);
    }
}
