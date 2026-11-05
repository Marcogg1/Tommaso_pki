namespace Innovalift.Pki.CeremonyTool;

/// <summary>Option parsing shared by the offline and Azure ceremony tools.</summary>
public static class CommandLine
{
    /// <summary>Parses <c>--name value</c> pairs after the verb; a flag with no value becomes "true".</summary>
    public static Dictionary<string, string> Options(string[] args)
    {
        var options = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 1; i < args.Length; i++)
        {
            if (args[i].StartsWith("--", StringComparison.Ordinal))
            {
                var key = args[i][2..];
                var hasValue = i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal);
                options[key] = hasValue ? args[++i] : "true";
            }
        }

        return options;
    }

    public static string Require(Dictionary<string, string> options, string name)
        => options.TryGetValue(name, out var value)
            ? value
            : throw new ArgumentException($"Missing required option --{name}");

    /// <summary>Reads a secret from the console without echoing it.</summary>
    public static string ReadPassword()
    {
        var password = new System.Text.StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                Console.WriteLine();
                return password.ToString();
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                if (password.Length > 0)
                {
                    password.Length--;
                }
            }
            else if (!char.IsControl(key.KeyChar))
            {
                password.Append(key.KeyChar);
            }
        }
    }
}
