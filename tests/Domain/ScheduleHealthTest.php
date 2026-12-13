<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Tests\Domain;

use PHPUnit\Framework\TestCase;
use SecurityUpdateNotifier\Domain\ScheduleHealth;

final class ScheduleHealthTest extends TestCase
{
    private const int NOW = 1_800_000_000;

    public function testNoAutomaticRunYet(): void
    {
        self::assertSame(ScheduleHealth::Never, ScheduleHealth::of(null, self::NOW));
    }

    public function testDailyRunIsOk(): void
    {
        self::assertSame(ScheduleHealth::Ok, ScheduleHealth::of(self::NOW - 25 * 3600, self::NOW));
    }

    public function testDelayedRunIsStillOk(): void
    {
        self::assertSame(ScheduleHealth::Ok, ScheduleHealth::of(self::NOW - ScheduleHealth::STALE_AFTER_HOURS * 3600, self::NOW));
    }

    public function testMissedRunsAreStale(): void
    {
        self::assertSame(ScheduleHealth::Stale, ScheduleHealth::of(self::NOW - ScheduleHealth::STALE_AFTER_HOURS * 3600 - 1, self::NOW));
        self::assertSame(ScheduleHealth::Stale, ScheduleHealth::of(self::NOW - 7 * 86400, self::NOW));
    }
}
