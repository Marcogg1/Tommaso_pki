namespace Innovalift.Pki.Api.RateLimiting;

/// <summary>
/// Retry-After values sent with the two 429 answers (sign API contract,
/// section 6), as delta-seconds. Values are rounded up and never zero: a
/// client told to wait zero seconds retries at once into the same refusal.
/// </summary>
public static class RetryAfter
{
    /// <summary>Seconds until the next UTC midnight, when the daily quota resets.</summary>
    public static int SecondsUntilNextUtcDay(DateTimeOffset now)
    {
        var utc = now.UtcDateTime;
        return Seconds(utc.Date.AddDays(1) - utc);
    }

    public static int Seconds(TimeSpan delay) => Math.Max(1, (int)Math.Ceiling(delay.TotalSeconds));
}
