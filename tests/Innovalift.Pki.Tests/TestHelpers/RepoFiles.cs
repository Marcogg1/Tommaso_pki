namespace Innovalift.Pki.Tests.TestHelpers;

/// <summary>
/// Locates committed repository files from a test binary. Tests that assert on
/// deployment artefacts must read the real file, not a copy: a copy drifts
/// silently and the test then guards nothing.
/// </summary>
public static class RepoFiles
{
    private const string RepoMarker = "Innovalift.Pki.sln";

    /// <summary>Absolute path of <paramref name="relativePath"/> under the repository root.</summary>
    public static string Path(string relativePath)
        => System.IO.Path.Combine(Root(), relativePath.Replace('/', System.IO.Path.DirectorySeparatorChar));

    public static string ReadAllText(string relativePath) => File.ReadAllText(Path(relativePath));

    private static string Root()
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory);
             directory is not null;
             directory = directory.Parent)
        {
            if (File.Exists(System.IO.Path.Combine(directory.FullName, RepoMarker)))
            {
                return directory.FullName;
            }
        }

        throw new InvalidOperationException(
            $"Could not locate '{RepoMarker}' walking up from '{AppContext.BaseDirectory}'.");
    }
}
