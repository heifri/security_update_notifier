<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Tests\Domain;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SecurityUpdateNotifier\Domain\Interval;
use SecurityUpdateNotifier\Domain\NotificationPolicy;

final class NotificationPolicyTest extends TestCase
{
    public function testNewFindingIsAlwaysDue(): void
    {
        $now = new DateTimeImmutable('2026-12-05 06:00');
        foreach (Interval::cases() as $interval) {
            self::assertTrue((new NotificationPolicy($interval))->isDue(null, $now), $interval->value);
        }
    }

    /**
     * @return iterable<string, array{Interval, string, bool}>
     */
    public static function reminderCases(): iterable
    {
        yield 'einmalig, nach einer Woche' => [Interval::Once, '-7 days', false];
        yield 'täglich, nach 22 Stunden' => [Interval::Daily, '-22 hours', false];
        yield 'täglich, nach 23 Stunden (Toleranz)' => [Interval::Daily, '-23 hours', true];
        yield 'täglich, nach 2 Tagen' => [Interval::Daily, '-2 days', true];
        yield 'wöchentlich, nach 6 Tagen' => [Interval::Weekly, '-6 days', false];
        yield 'wöchentlich, nach 6 Tagen 23 Stunden' => [Interval::Weekly, '-6 days -23 hours', true];
    }

    #[DataProvider('reminderCases')]
    public function testReminder(Interval $interval, string $sentAgo, bool $expected): void
    {
        $now = new DateTimeImmutable('2026-12-05 06:00');
        $lastSent = $now->modify($sentAgo);

        self::assertSame($expected, (new NotificationPolicy($interval))->isDue($lastSent, $now));
    }
}
