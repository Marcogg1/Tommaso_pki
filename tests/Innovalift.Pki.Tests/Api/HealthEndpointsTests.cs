using System.Net;

namespace Innovalift.Pki.Tests.Api;

public class HealthEndpointsTests : IClassFixture<PkiApiFactory>
{
    private readonly PkiApiFactory _factory;

    public HealthEndpointsTests(PkiApiFactory factory) => _factory = factory;

    [Fact]
    public async Task Liveness_is_anonymous_and_ignores_dependencies()
    {
        using var client = _factory.Anonymous();
        var response = await client.GetAsync("/health/live");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("Healthy", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Readiness_reports_dependency_checks()
    {
        using var client = _factory.Anonymous();
        var response = await client.GetAsync("/health/ready");

        // SQLite-backed test host: the SQL dependency is reachable.
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("Healthy", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Aggregate_health_remains_available()
    {
        using var client = _factory.Anonymous();
        var response = await client.GetAsync("/health");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }
}
