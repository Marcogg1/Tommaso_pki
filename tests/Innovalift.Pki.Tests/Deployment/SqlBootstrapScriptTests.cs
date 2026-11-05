using System.Text.RegularExpressions;
using Innovalift.Pki.SqlBootstrap;

namespace Innovalift.Pki.Tests.Deployment;

public class SqlBootstrapScriptTests
{
    [Fact]
    public void Sid_literal_for_known_guid_matches_sql_server_byte_order()
    {
        // SQL Server stores a uniqueidentifier with the first three groups
        // little-endian and the last eight bytes as-is. A wrong byte order
        // creates a user that exists but never authenticates.
        var literal = SqlBootstrapScript.BuildSidLiteral(Guid.Parse("00112233-4455-6677-8899-aabbccddeeff"));

        Assert.Equal("0x33221100554477668899AABBCCDDEEFF", literal);
    }

    [Fact]
    public void Script_shape_creates_external_user_with_sid_guarded_idempotently()
    {
        var script = SqlBootstrapScript.Build("contoso-pki-id", Guid.Parse("00112233-4455-6677-8899-aabbccddeeff"));

        // CREATE USER with a 32-hex-digit binary literal and TYPE = E,
        // guarded by IF NOT EXISTS on sys.database_principals.
        Assert.Matches(
            new Regex(@"IF NOT EXISTS \(SELECT 1 FROM sys\.database_principals WHERE name = N'contoso-pki-id'\)\s*BEGIN\s*CREATE USER \[contoso-pki-id\] WITH SID = 0x[0-9A-F]{32}, TYPE = E;", RegexOptions.Singleline),
            script);

        // Role grants follow, each idempotently guarded.
        Assert.Matches(@"IF NOT EXISTS \([^)]*db_datareader[\s\S]*?\)\s*ALTER ROLE db_datareader ADD MEMBER \[contoso-pki-id\];", script);
        Assert.Matches(@"IF NOT EXISTS \([^)]*db_datawriter[\s\S]*?\)\s*ALTER ROLE db_datawriter ADD MEMBER \[contoso-pki-id\];", script);

        // No expression-based SID (the run-590 syntax error class).
        Assert.DoesNotContain("CONVERT", script);
    }

    [Theory]
    [InlineData("bad]name")]
    [InlineData("bad;name")]
    [InlineData("bad'name")]
    public void Invalid_identity_names_are_rejected(string name)
    {
        Assert.Throws<ArgumentException>(() => SqlBootstrapScript.Build(name, Guid.NewGuid()));
    }
}
