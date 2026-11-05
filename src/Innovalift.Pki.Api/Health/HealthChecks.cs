using Azure.Core;
using Azure.Security.KeyVault.Keys;
using Innovalift.Pki.Infrastructure.Persistence;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace Innovalift.Pki.Api.Health;

/// <summary>
/// Health endpoints contract:
///   /health/live  — process alive only, no dependency checks (liveness probe).
///                   A liveness probe that depends on SQL/KV would turn every
///                   transient dependency hiccup into a restart loop.
///   /health/ready — dependency checks (SQL + Key Vault), each bounded to
///                   <see cref="DependencyCheckTimeout"/> and returning
///                   unhealthy fast instead of hanging (readiness probe).
///   /health       — aggregate of everything, for humans and runbooks.
/// </summary>
public static class HealthConstants
{
    public const string ReadyTag = "ready";

    /// <summary>Upper bound for one dependency check; probes must configure timeoutSeconds above this.</summary>
    public static readonly TimeSpan DependencyCheckTimeout = TimeSpan.FromSeconds(5);
}

/// <summary>SQL reachability check (spec §8: /health covers KV/SQL reachability), bounded at 5s.</summary>
public sealed class SqlHealthCheck(PkiDbContext db) : IHealthCheck
{
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken ct = default)
    {
        using var bounded = CancellationTokenSource.CreateLinkedTokenSource(ct);
        bounded.CancelAfter(HealthConstants.DependencyCheckTimeout);
        try
        {
            return await db.Database.CanConnectAsync(bounded.Token)
                ? HealthCheckResult.Healthy("database reachable")
                : HealthCheckResult.Unhealthy("database not reachable");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return HealthCheckResult.Unhealthy($"database check timed out after {HealthConstants.DependencyCheckTimeout.TotalSeconds}s");
        }
        catch (Exception ex)
        {
            return HealthCheckResult.Unhealthy("database not reachable", ex);
        }
    }
}

/// <summary>
/// Key Vault reachability check. Reads the signing key's metadata (the
/// managed identity's Crypto User role includes keys/read), bounded at 5s,
/// and caches the result briefly so probe polling does not hammer the vault.
/// </summary>
public sealed class KeyVaultHealthCheck : IHealthCheck
{
    private static readonly TimeSpan CacheDuration = TimeSpan.FromMinutes(5);
    private readonly KeyClient _keyClient;
    private readonly string _keyName;
    private readonly TimeProvider _timeProvider;
    private (DateTimeOffset At, HealthCheckResult Result)? _cached;

    public KeyVaultHealthCheck(string keyVaultKeyId, TokenCredential credential, TimeProvider timeProvider)
    {
        var keyUri = new Uri(keyVaultKeyId);
        _keyClient = new KeyClient(new Uri(keyUri.GetLeftPart(UriPartial.Authority)), credential);
        _keyName = keyUri.Segments[2].TrimEnd('/');
        _timeProvider = timeProvider;
    }

    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken ct = default)
    {
        var now = _timeProvider.GetUtcNow();
        if (_cached is { } cached && now - cached.At < CacheDuration)
        {
            return cached.Result;
        }

        using var bounded = CancellationTokenSource.CreateLinkedTokenSource(ct);
        bounded.CancelAfter(HealthConstants.DependencyCheckTimeout);
        HealthCheckResult result;
        try
        {
            await _keyClient.GetKeyAsync(_keyName, cancellationToken: bounded.Token);
            result = HealthCheckResult.Healthy("key vault reachable");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            result = HealthCheckResult.Unhealthy($"key vault check timed out after {HealthConstants.DependencyCheckTimeout.TotalSeconds}s");
        }
        catch (Exception ex)
        {
            result = HealthCheckResult.Unhealthy("key vault not reachable", ex);
        }

        _cached = (now, result);
        return result;
    }
}
