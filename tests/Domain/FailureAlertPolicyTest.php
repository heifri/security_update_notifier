<?php

declare(strict_types=1);

namespace SecurityUpdateNotifier\Tests\Domain;

use PHPUnit\Framework\TestCase;
use SecurityUpdateNotifier\Domain\FailureAlertPolicy;

final class FailureAlertPolicyTest extends TestCase
{
    private const int DAY = 86400;

    public function testNoAlertWithinThreeDays(): void
    {
        $now = 10 * self::DAY;
        self::assertFalse((new FailureAlertPolicy())->shouldAlert($now - 2 * self::DAY, null, $now));
    }

    public function testAlertAfterThreeDays(): void
    {
        $now = 10 * self::DAY;
        self::assertTrue((new FailureAlertPolicy())->shouldAlert($now - 3 * self::DAY, null, $now));
    }

    public function testAtMostOncePerDay(): void
    {
        $now = 10 * self::DAY;
        $policy = new FailureAlertPolicy();

        self::assertFalse($policy->shouldAlert($now - 5 * self::DAY, $now - 3600, $now), 'vor einer Stunde gewarnt');
        self::assertTrue($policy->shouldAlert($now - 5 * self::DAY, $now - 23 * 3600, $now), 'vor 23 Stunden gewarnt');
    }
}
