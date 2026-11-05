using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace Innovalift.Pki.Infrastructure.Persistence;

/// <summary>
/// Design-time factory for `dotnet ef migrations` (spec §9: migrations ship
/// in-repo and are applied explicitly by the deploy runbook). The connection
/// string is a placeholder — migration generation never connects.
/// </summary>
public sealed class DesignTimeDbContextFactory : IDesignTimeDbContextFactory<PkiDbContext>
{
    public PkiDbContext CreateDbContext(string[] args)
    {
        var options = new DbContextOptionsBuilder<PkiDbContext>()
            .UseSqlServer("Server=(designtime);Database=InnovaliftPki;Integrated Security=true;TrustServerCertificate=true")
            .Options;
        return new PkiDbContext(options);
    }
}
