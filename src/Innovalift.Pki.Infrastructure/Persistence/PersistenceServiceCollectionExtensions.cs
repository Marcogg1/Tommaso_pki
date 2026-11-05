using Innovalift.Pki.Core.Ledger;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Innovalift.Pki.Infrastructure.Persistence;

public static class PersistenceServiceCollectionExtensions
{
    /// <summary>
    /// Registers the SQL Server-backed issuance ledger (spec §9). Migrations
    /// are applied by the deploy runbook, never on service start.
    /// </summary>
    public static IServiceCollection AddPkiPersistence(this IServiceCollection services, string connectionString)
    {
        services.AddDbContext<PkiDbContext>(options => options.UseSqlServer(connectionString));
        return services.AddPkiLedgerPorts();
    }

    /// <summary>Registers the ledger ports against an already-configured <see cref="PkiDbContext"/> (used by tests with SQLite).</summary>
    public static IServiceCollection AddPkiLedgerPorts(this IServiceCollection services)
    {
        services.AddScoped<IIssuanceLedger, EfIssuanceLedger>();
        services.AddScoped<IAuthorizationStore, EfAuthorizationStore>();
        services.AddScoped<IAuditLog, EfAuditLog>();
        return services;
    }
}
