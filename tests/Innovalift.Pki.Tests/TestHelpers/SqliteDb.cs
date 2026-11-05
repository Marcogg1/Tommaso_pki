using Innovalift.Pki.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Innovalift.Pki.Tests.TestHelpers;

/// <summary>
/// File-backed SQLite database for ledger tests. SQLite enforces the same
/// filtered (partial) unique indexes as SQL Server, so the P9 concurrency
/// contract is exercised against a real database engine (spec §12).
/// </summary>
public sealed class SqliteDb : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"innovalift-pki-test-{Guid.NewGuid():N}.db");

    public SqliteDb()
    {
        using var db = CreateContext();
        db.Database.EnsureCreated();
    }

    public PkiDbContext CreateContext()
    {
        var options = new DbContextOptionsBuilder<PkiDbContext>()
            .UseSqlite($"Data Source={_path}")
            .Options;
        return new PkiDbContext(options);
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try
        {
            File.Delete(_path);
        }
        catch (IOException)
        {
            // Best-effort cleanup of temp files.
        }
    }
}
