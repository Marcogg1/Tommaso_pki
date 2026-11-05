using Innovalift.Pki.SqlBootstrap;
using Microsoft.Data.SqlClient;

// Idempotent database bootstrap for the PKI service (deployment guide §5):
// creates the service's managed-identity database user and grants the
// data roles. Run by the pipeline's migration stage after `dotnet ef
// database update`; safe to re-run (skips everything that already exists).
//
//   dotnet run --project tools/sql-bootstrap -- --server <fqdn> --database <db> \
//       --identity-name <uami-name> --identity-client-id <uami-client-id-guid> [--print-only]
//
// Authentication: Active Directory Default (Azure CLI / pipeline service
// connection / developer login). The caller must be in the SQL Entra admin
// group.
//
// The user is created WITH SID derived from the identity's CLIENT id
// (TYPE = E), as a precomputed binary literal (T-SQL rejects expressions in
// the SID clause, and CREATE USER ... FROM EXTERNAL PROVIDER would need a
// server identity with Directory Reader permission — error 33134).
// --print-only emits the exact T-SQL without connecting; the script is also
// always printed before execution so pipeline logs show what ran.

string? server = null, database = null, identityName = null, identityClientId = null;
var printOnly = false;
for (var i = 0; i < args.Length; i++)
{
    switch (args[i])
    {
        case "--server": server = args[++i]; break;
        case "--database": database = args[++i]; break;
        case "--identity-name": identityName = args[++i]; break;
        case "--identity-client-id": identityClientId = args[++i]; break;
        case "--print-only": printOnly = true; break;
    }
}

if (identityName is null || identityClientId is null || (!printOnly && (server is null || database is null)))
{
    Console.Error.WriteLine("Usage: --server <fqdn> --database <db> --identity-name <managed-identity-name> --identity-client-id <guid> [--print-only]");
    return 2;
}

if (!Guid.TryParse(identityClientId, out var clientIdGuid))
{
    Console.Error.WriteLine("Invalid --identity-client-id: not a GUID.");
    return 2;
}

string script;
try
{
    script = SqlBootstrapScript.Build(identityName, clientIdGuid);
}
catch (ArgumentException ex)
{
    Console.Error.WriteLine(ex.Message);
    return 2;
}

Console.WriteLine("-- sql-bootstrap T-SQL --");
Console.WriteLine(script);
Console.WriteLine("-- end T-SQL --");

if (printOnly)
{
    return 0;
}

var connectionString = new SqlConnectionStringBuilder
{
    DataSource = $"tcp:{server},1433",
    InitialCatalog = database,
    Authentication = SqlAuthenticationMethod.ActiveDirectoryDefault,
    Encrypt = SqlConnectionEncryptOption.Mandatory,
    ConnectTimeout = 60,
}.ConnectionString;

await using var connection = new SqlConnection(connectionString);
await connection.OpenAsync();
await using var command = new SqlCommand(script, connection);
await command.ExecuteNonQueryAsync();

Console.WriteLine($"Database user '{identityName}' present with db_datareader + db_datawriter on {database}.");
return 0;
