using Innovalift.Pki.Api.RateLimiting;

namespace Innovalift.Pki.Tests.Api;

/// <summary>Retry-After values sent with the two 429 answers (sign API contract, section 6).</summary>
public class RetryAfterTests
{
    [Theory]
    [InlineData("2026-10-07T00:00:00+00:00", 86400)]
    [InlineData("2026-10-07T12:00:00+00:00", 43200)]
    [InlineData("2026-10-07T23:59:59+00:00", 1)]
    [InlineData("2026-10-07T23:59:59.900+00:00", 1)]
    [InlineData("2026-10-07T23:30:00+02:00", 9000)] // 21:30 UTC: the quota day is UTC, not local
    public void Seconds_until_next_utc_day_round_up_and_never_reach_zero(string now, int expected)
        => Assert.Equal(expected, RetryAfter.SecondsUntilNextUtcDay(DateTimeOffset.Parse(now, System.Globalization.CultureInfo.InvariantCulture)));

    [Theory]
    [InlineData(0.0, 1)]
    [InlineData(0.2, 1)]
    [InlineData(1.0, 1)]
    [InlineData(1.2, 2)]
    [InlineData(59.0, 59)]
    public void Seconds_round_a_delay_up_to_at_least_one(double seconds, int expected)
        => Assert.Equal(expected, RetryAfter.Seconds(TimeSpan.FromSeconds(seconds)));
}
