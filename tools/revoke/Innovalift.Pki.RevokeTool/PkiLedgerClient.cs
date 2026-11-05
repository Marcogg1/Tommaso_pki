using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace Innovalift.Pki.RevokeTool;

/// <summary>A refusal or failure of a call, with the service's problem code when it sent one.</summary>
public sealed class PkiCallException(string code, string message) : Exception(message)
{
    public string Code { get; } = code;
}

/// <summary>The ledger as one page of reads, with the service's own clock.</summary>
public sealed record LedgerSnapshot(IReadOnlyList<LedgerRecord> Records, DateTimeOffset? ServerDate);

/// <summary>
/// The two calls the tool makes (sign API contract, sections 9 and 10).
/// Redirects are failures, never hops: the token is sent to the configured
/// instance only.
/// </summary>
public sealed class PkiLedgerClient(HttpClient http, Uri baseUrl, string token)
{
    private const int PageSize = 200;
    private const int MaxPages = 50;

    public static HttpClient CreateHttpClient() => new(new HttpClientHandler { AllowAutoRedirect = false })
    {
        Timeout = TimeSpan.FromSeconds(30),
    };

    public async Task<LedgerSnapshot> QueryByCnAsync(string cn, CancellationToken ct)
    {
        var records = new List<LedgerRecord>();
        DateTimeOffset? serverDate = null;

        for (var page = 1; page <= MaxPages; page++)
        {
            var url = new Uri(baseUrl,
                $"/api/v1/certificates?cn={Uri.EscapeDataString(cn)}&page={page}&pageSize={PageSize}");
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            using var response = await SendAsync(request, ct);
            serverDate ??= response.Headers.Date;

            var items = await response.Content.ReadFromJsonAsync<JsonElement>(ct);
            if (items.ValueKind != JsonValueKind.Array)
            {
                throw new PkiCallException("unexpected_answer", "The ledger query did not answer a list.");
            }

            foreach (var item in items.EnumerateArray())
            {
                records.Add(new LedgerRecord(
                    item.GetProperty("serialNumber").GetString() ?? "",
                    item.TryGetProperty("profile", out var p) ? p.GetString() ?? "" : "",
                    item.TryGetProperty("cn", out var c) ? c.GetString() ?? "" : "",
                    item.TryGetProperty("status", out var s) ? s.GetString() ?? "" : "",
                    Moment(item, "issuedAt"),
                    Moment(item, "notAfter")));
            }

            if (items.GetArrayLength() < PageSize)
            {
                return new LedgerSnapshot(records, serverDate);
            }
        }

        throw new PkiCallException("too_many_records", $"The ledger holds more than {MaxPages * PageSize} records for this Cloud ID.");
    }

    public async Task RevokeAsync(string serialNumber, string reason, string note, CancellationToken ct)
    {
        var url = new Uri(baseUrl, $"/api/v1/certificates/{Uri.EscapeDataString(serialNumber)}/revoke");
        using var request = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = JsonContent.Create(new { reason, note }),
        };
        using var _ = await SendAsync(request, ct);
    }

    private async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        HttpResponseMessage response;
        try
        {
            response = await http.SendAsync(request, ct);
        }
        catch (HttpRequestException ex)
        {
            throw new PkiCallException("unreachable", $"The instance did not answer: {ex.Message}");
        }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new PkiCallException("timeout", "The instance did not answer within 30 seconds.");
        }

        if (response.IsSuccessStatusCode)
        {
            return response;
        }

        using (response)
        {
            var status = (int)response.StatusCode;
            if (status is >= 300 and < 400)
            {
                throw new PkiCallException("redirect",
                    $"The instance answered {status}, redirecting to {response.Headers.Location}. Redirects are not followed: check --base-url.");
            }

            if (response.StatusCode == HttpStatusCode.Unauthorized)
            {
                throw new PkiCallException("unauthorized",
                    "The instance refused the sign-in (401): the token is for another tenant or audience. Check --pki-app-id and the tenant of 'az login'.");
            }

            var code = "http_" + status.ToString(CultureInfo.InvariantCulture);
            var detail = $"The instance answered {status}.";
            try
            {
                var problem = await response.Content.ReadFromJsonAsync<JsonElement>(ct);
                if (problem.ValueKind == JsonValueKind.Object)
                {
                    if (problem.TryGetProperty("code", out var c) && c.GetString() is { } problemCode)
                    {
                        code = problemCode;
                    }

                    var title = problem.TryGetProperty("title", out var t) ? t.GetString() : null;
                    var more = problem.TryGetProperty("detail", out var d) ? d.GetString() : null;
                    detail = $"The instance answered {status}: {title} {more}".Trim();
                }
            }
            catch (Exception ex) when (ex is JsonException or NotSupportedException)
            {
                // No problem body: the status code is all there is.
            }

            throw new PkiCallException(code, detail);
        }
    }

    private static DateTimeOffset? Moment(JsonElement item, string name)
        => item.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            && DateTimeOffset.TryParse(value.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.None, out var moment)
            ? moment.ToUniversalTime()
            : null;
}
