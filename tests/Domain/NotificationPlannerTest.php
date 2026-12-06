<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Tests\Domain;

use DateTimeImmutable;
use PHPUnit\Framework\TestCase;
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
        self::assertSame(['addon:a@1.1.0' => ['first' => $now->getTimestamp(), 'last' => $now->getTimestamp()]], $plan->stateAfter(true));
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
}
