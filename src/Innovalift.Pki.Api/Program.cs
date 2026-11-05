using Azure.Identity;
using Innovalift.Pki.Api.Auth;
using Innovalift.Pki.Api.Endpoints;
using Innovalift.Pki.Api.Health;
using Innovalift.Pki.Api.RateLimiting;
using Innovalift.Pki.Core.Configuration;
using Innovalift.Pki.Core.Issuance;
using Innovalift.Pki.Core.Signing;
using Innovalift.Pki.Infrastructure.Persistence;
using Innovalift.Pki.Infrastructure.Signing;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

// --- Configuration -----------------------------------------------------------
var pkiOptions = PkiConfigurationLoader.Load(builder.Configuration);

var authOptions = new Innovalift.Pki.Api.Auth.AuthenticationOptions();
builder.Configuration.GetSection("Authentication").Bind(authOptions);

// --- Signer (spec §7.2) ------------------------------------------------------
var useEphemeralSigner = builder.Configuration.GetValue<bool>("Pki:UseEphemeralSigner");
if (pkiOptions.Ca.KeyVaultKeyId is { Length: > 0 } keyVaultKeyId)
{
    var credential = new DefaultAzureCredential();
    builder.Services.AddSingleton<ISigner>(_ =>
        KeyVaultSigner.Create(keyVaultKeyId, credential, pkiOptions.Ca.IntermediatePem));
    builder.Services.AddSingleton(TimeProvider.System);
    builder.Services.AddHealthChecks()
        .AddCheck<SqlHealthCheck>("sql", tags: [HealthConstants.ReadyTag])
        .AddCheck("keyvault", new KeyVaultHealthCheck(keyVaultKeyId, credential, TimeProvider.System), tags: [HealthConstants.ReadyTag]);
}
else if (useEphemeralSigner)
{
    // Development-only: complete in-memory chain, regenerated on each start.
    var ephemeral = EphemeralSigner.CreateTestChain();
    builder.Services.AddSingleton<ISigner>(ephemeral);
    builder.Services.AddSingleton(ephemeral);
    builder.Services.AddSingleton(TimeProvider.System);
    builder.Services.AddHealthChecks().AddCheck<SqlHealthCheck>("sql", tags: [HealthConstants.ReadyTag]);

    // The /ca endpoint serves the ephemeral chain when no real CA is configured.
    pkiOptions = pkiOptions with
    {
        Ca = pkiOptions.Ca with
        {
            RootPem = ephemeral.RootCertificate.ExportCertificatePem(),
            IntermediatePem = ephemeral.IssuerCertificate.ExportCertificatePem(),
        },
    };
}
else
{
    throw new InvalidOperationException(
        "No signer configured: set Pki:Ca:KeyVaultKeyId (production) or Pki:UseEphemeralSigner=true (development).");
}

builder.Services.AddSingleton(pkiOptions);

// --- Persistence (spec §9; migrations are applied by the runbook, never here) --
var databaseProvider = builder.Configuration.GetValue<string>("Pki:Database:Provider") ?? "SqlServer";
var connectionString = builder.Configuration.GetConnectionString("PkiDatabase");
if (string.Equals(databaseProvider, "Sqlite", StringComparison.OrdinalIgnoreCase))
{
    builder.Services.AddDbContext<PkiDbContext>(o => o.UseSqlite(connectionString ?? "Data Source=pki-dev.db"));
    builder.Services.AddPkiLedgerPorts();
}
else
{
    builder.Services.AddPkiPersistence(connectionString
        ?? throw new InvalidOperationException("ConnectionStrings:PkiDatabase is required."));
}

// --- Domain services ---------------------------------------------------------
builder.Services.AddSingleton<ClientResolver>();
builder.Services.AddScoped<IssuanceService>();

// --- Telemetry (spec §4): no-op without APPLICATIONINSIGHTS_CONNECTION_STRING --
builder.Services.AddApplicationInsightsTelemetry();

// --- Security (spec §7.1, §7.3) ----------------------------------------------
builder.Services.AddPkiAuthentication(authOptions);
builder.Services.AddPkiRateLimiting();

builder.WebHost.ConfigureKestrel(kestrel =>
    kestrel.ConfigureHttpsDefaults(https =>
        https.ClientCertificateMode = ClientCertificateMode.AllowCertificate));

var app = builder.Build();

// Development-only SQLite convenience: schema without migrations.
if (string.Equals(databaseProvider, "Sqlite", StringComparison.OrdinalIgnoreCase))
{
    using var scope = app.Services.CreateScope();
    scope.ServiceProvider.GetRequiredService<PkiDbContext>().Database.EnsureCreated();
}

app.UseAuthentication();
app.UseAuthorization();
app.UseRateLimiter();

app.MapCertificateEndpoints();
app.MapAuthorizationEndpoints();
app.MapCaEndpoints();

// Probe contract (see HealthConstants): /health/live = process only,
// /health/ready = bounded dependency checks, /health = aggregate for
// humans/runbooks. The App Insights alert rule watches request telemetry,
// not these endpoints.
app.MapHealthChecks("/health").AllowAnonymous();
app.MapHealthChecks("/health/live", new Microsoft.AspNetCore.Diagnostics.HealthChecks.HealthCheckOptions
{
    Predicate = _ => false,
}).AllowAnonymous();
app.MapHealthChecks("/health/ready", new Microsoft.AspNetCore.Diagnostics.HealthChecks.HealthCheckOptions
{
    Predicate = registration => registration.Tags.Contains(HealthConstants.ReadyTag),
}).AllowAnonymous();

app.Run();

/// <summary>Exposed for WebApplicationFactory-based integration tests.</summary>
public partial class Program;
