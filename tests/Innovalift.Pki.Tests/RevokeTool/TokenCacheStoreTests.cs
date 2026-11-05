using Innovalift.Pki.RevokeTool;

namespace Innovalift.Pki.Tests.RevokeTool;

public class TokenCacheStoreTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"innovalift-pki-cache-{Guid.NewGuid():N}");

    public void Dispose()
    {
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    [Fact]
    public async Task Logout_deletes_the_cache_file()
    {
        Directory.CreateDirectory(_directory);
        var file = Path.Combine(_directory, TokenCacheStore.FileName);
        await File.WriteAllBytesAsync(file, [1, 2, 3]);

        await new TokenCacheStore(_directory).ClearAsync();

        Assert.False(File.Exists(file));
    }

    [Fact]
    public async Task Logout_without_a_cache_is_not_an_error()
    {
        await new TokenCacheStore(_directory).ClearAsync();

        Assert.False(Directory.Exists(_directory));
    }
}
