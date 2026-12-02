using System.Text.Json;
using Siztek.Infrastructure.Collector.Models;
namespace Siztek.Infrastructure.Collector.Configuration;
public static class DiscoveryPreviewStore
{
    public static string PathName => Path.Combine(CollectorConfigStore.ConfigDirectory, "discovery-preview.json");
    public static string Save(DiscoveryResult result)
    {
        Directory.CreateDirectory(CollectorConfigStore.ConfigDirectory);
        var tmp = PathName + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true }));
        File.Move(tmp, PathName, true);
        return PathName;
    }
    public static DiscoveryResult Load()
    {
        if (!File.Exists(PathName)) return new();
        return JsonSerializer.Deserialize<DiscoveryResult>(File.ReadAllText(PathName)) ?? new();
    }
}
