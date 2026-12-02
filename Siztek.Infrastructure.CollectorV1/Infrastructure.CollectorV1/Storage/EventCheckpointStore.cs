using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Siztek.Infrastructure.Collector.Storage;

public readonly record struct EventWindow(DateTimeOffset Start, DateTimeOffset End);

public sealed class EventCheckpointStore(string directory)
{
    public EventWindow ReadWindow(string source, string target, DateTimeOffset now)
    {
        string path = GetPath(source, target);
        if (!File.Exists(path))
            return new EventWindow(now.AddDays(-1), now);

        DateTimeOffset previous = DateTimeOffset.ParseExact(File.ReadAllText(path), "O",
            CultureInfo.InvariantCulture, DateTimeStyles.None);
        if (previous > now)
            throw new InvalidOperationException($"Event checkpoint is ahead of the current clock: {source}/{target}.");
        DateTimeOffset start = previous.AddMinutes(-5);
        DateTimeOffset oldest = now.AddDays(-30);
        return new EventWindow(start < oldest ? oldest : start, now);
    }

    public void Commit(string source, string target, EventWindow window, Action persistEvents)
    {
        persistEvents();
        Directory.CreateDirectory(directory);
        string path = GetPath(source, target);
        string temporary = path + ".tmp";
        File.WriteAllText(temporary, window.End.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
        File.Move(temporary, path, overwrite: true);
    }

    private string GetPath(string source, string target) =>
        Path.Combine(directory, Convert.ToHexString(SHA256.HashData(
            Encoding.UTF8.GetBytes(source + ":" + target.Trim().ToUpperInvariant()))) + ".checkpoint");
}