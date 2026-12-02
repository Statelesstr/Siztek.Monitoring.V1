namespace Siztek.Infrastructure.Collector.Configuration;

// Only the final wizard confirmation will create this marker in a later stage.
// A selection or a discovery preview alone can never enable collection.
public static class CollectionActivationStore
{
    public static string PathName => Path.Combine(CollectorConfigStore.ConfigDirectory, "collection-enabled.json");
    public static void Enable()
    {
        Directory.CreateDirectory(CollectorConfigStore.ConfigDirectory);
        string temp = PathName + ".tmp";
        File.WriteAllText(temp, System.Text.Json.JsonSerializer.Serialize(new { Enabled = true, ActivatedAt = DateTimeOffset.UtcNow }));
        File.Move(temp, PathName, true);
    }
    public static void Disable()
    {
        Directory.CreateDirectory(CollectorConfigStore.ConfigDirectory);
        string temp = PathName + ".tmp";
        File.WriteAllText(temp, System.Text.Json.JsonSerializer.Serialize(new { Enabled = false, DeactivatedAt = DateTimeOffset.UtcNow }));
        File.Move(temp, PathName, true);
    }
    public static bool IsEnabled()
    {
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(PathName));
            return doc.RootElement.TryGetProperty("Enabled", out var enabled) && enabled.ValueKind == System.Text.Json.JsonValueKind.True;
        }
        catch { return false; }
    }
}
