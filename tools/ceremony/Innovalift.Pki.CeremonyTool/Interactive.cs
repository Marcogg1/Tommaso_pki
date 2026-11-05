namespace Innovalift.Pki.CeremonyTool;

/// <summary>
/// Console prompting for the guided ceremony. Kept out of the Operations
/// library so the ceremony logic itself stays free of I/O and testable.
/// </summary>
internal static class Interactive
{
    /// <summary>
    /// False when input is redirected (a script, a pipeline). The tool then
    /// reports missing options instead of blocking on a prompt nobody sees.
    /// </summary>
    public static bool Available => !Console.IsInputRedirected;

    /// <summary>Asks for a value, offering a default that Enter accepts.</summary>
    public static string Ask(string label, string? defaultValue)
    {
        while (true)
        {
            Console.Write(string.IsNullOrWhiteSpace(defaultValue) ? $"{label}: " : $"{label} [{defaultValue}]: ");
            var answer = Console.ReadLine();
            if (!string.IsNullOrWhiteSpace(answer))
            {
                return answer.Trim();
            }

            if (!string.IsNullOrWhiteSpace(defaultValue))
            {
                return defaultValue;
            }
        }
    }

    /// <summary>
    /// Asks for a value that may be left blank; returns null when skipped.
    /// The hint says what leaving it blank actually does - "(optional)" is
    /// right for a field that simply goes unrecorded, and misleading for one
    /// where a blank answer skips a step.
    /// </summary>
    public static string? AskOptional(string label, string hint = "optional")
    {
        Console.Write($"{label} ({hint}): ");
        var answer = Console.ReadLine()?.Trim();
        return string.IsNullOrWhiteSpace(answer) ? null : answer;
    }

    /// <summary>Explicit yes/no confirmation. Anything but an explicit yes is a no.</summary>
    public static bool Confirm(string question)
    {
        while (true)
        {
            Console.Write($"{question} [y/N]: ");
            switch (Console.ReadLine()?.Trim().ToLowerInvariant())
            {
                case "y" or "yes":
                    return true;
                case "" or null or "n" or "no":
                    return false;
                default:
                    Console.Error.WriteLine("Answer y or n.");
                    break;
            }
        }
    }
}
