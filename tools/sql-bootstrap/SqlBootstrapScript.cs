namespace Innovalift.Pki.SqlBootstrap;

/// <summary>
/// Pure T-SQL generation for the managed-identity database user bootstrap.
/// Kept free of any connection so the exact statements are unit-testable and
/// printable (--print-only) before execution.
/// </summary>
public static class SqlBootstrapScript
{
    /// <summary>
    /// SQL Server binary literal for an Entra application/managed-identity
    /// SID. Guid.ToByteArray() matches SQL Server's uniqueidentifier
    /// varbinary(16) layout (first three groups little-endian, last eight
    /// bytes as-is), so this equals
    /// CONVERT(varbinary(16), CAST('&lt;clientId&gt;' AS uniqueidentifier)).
    /// </summary>
    public static string BuildSidLiteral(Guid identityClientId)
        => "0x" + Convert.ToHexString(identityClientId.ToByteArray());

    /// <summary>
    /// Idempotent bootstrap script: creates the external (TYPE = E) user with
    /// the client-id-derived SID and grants the data roles, each step guarded
    /// so re-runs are no-ops.
    /// </summary>
    public static string Build(string identityName, Guid identityClientId)
    {
        if (identityName.Contains(']') || identityName.Contains(';') || identityName.Contains('\''))
        {
            throw new ArgumentException("Invalid identity name.", nameof(identityName));
        }

        var sidLiteral = BuildSidLiteral(identityClientId);

        return $"""
            IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'{identityName}')
            BEGIN
                CREATE USER [{identityName}] WITH SID = {sidLiteral}, TYPE = E;
                PRINT 'created user';
            END

            IF NOT EXISTS (
                SELECT 1 FROM sys.database_role_members rm
                JOIN sys.database_principals r ON rm.role_principal_id = r.principal_id AND r.name = N'db_datareader'
                JOIN sys.database_principals m ON rm.member_principal_id = m.principal_id AND m.name = N'{identityName}')
                ALTER ROLE db_datareader ADD MEMBER [{identityName}];

            IF NOT EXISTS (
                SELECT 1 FROM sys.database_role_members rm
                JOIN sys.database_principals r ON rm.role_principal_id = r.principal_id AND r.name = N'db_datawriter'
                JOIN sys.database_principals m ON rm.member_principal_id = m.principal_id AND m.name = N'{identityName}')
                ALTER ROLE db_datawriter ADD MEMBER [{identityName}];
            """;
    }
}
