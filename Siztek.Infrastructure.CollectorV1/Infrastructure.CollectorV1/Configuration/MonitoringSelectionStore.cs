using System.Text.Json;
using Siztek.Infrastructure.Collector.Models;

namespace Siztek.Infrastructure.Collector.Configuration;

public sealed class MonitoringSelection
{
    public bool Approved { get; set; }
    public bool EmptyScopeConfirmed { get; set; }
    public DateTimeOffset ApprovedAt { get; set; }
    public List<string> DeviceKeys { get; set; } = new();
}

public static class MonitoringSelectionStore
{
    public static string PathName => Path.Combine(CollectorConfigStore.ConfigDirectory, "monitoring-selection.json");
    public static string Key(DiscoveryItem item) => item.Category.Trim().ToUpperInvariant() + "|" +
        (!string.IsNullOrWhiteSpace(item.DeviceId) ? item.DeviceId : item.IPAddress).Trim().ToUpperInvariant();
    public static string Key(DiscoveredServer item) => "WINDOWS SERVER|" +
        (!string.IsNullOrWhiteSpace(item.DeviceId) ? item.DeviceId : item.Fqdn).Trim().ToUpperInvariant();
    public static MonitoringSelection Load()
    {
        try { return JsonSerializer.Deserialize<MonitoringSelection>(File.ReadAllText(PathName)) ?? new(); }
        catch { return new(); } // Fail closed: no approval, no collection.
    }
    public static bool IsSelected(DiscoveryItem item) => IsSelected(Key(item));
    public static bool IsSelected(DiscoveredServer item) => IsSelected(Key(item));
    public static bool IsSelected(string key)
    {
        var state = Load();
        return state.Approved && state.DeviceKeys.Contains(key, StringComparer.OrdinalIgnoreCase);
    }
    public static void Save(IEnumerable<string> keys, bool confirmEmptyScope = false)
    {
        var devices = keys.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (devices.Count == 0 && !confirmEmptyScope)
            throw new InvalidOperationException("Empty monitoring scope requires explicit confirmation.");
        var state = new MonitoringSelection { Approved = true, EmptyScopeConfirmed = devices.Count == 0, ApprovedAt = DateTimeOffset.UtcNow,
            DeviceKeys = devices };
        Directory.CreateDirectory(CollectorConfigStore.ConfigDirectory);
        string tmp = PathName + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(state, new JsonSerializerOptions { WriteIndented = true }));
        File.Move(tmp, PathName, true);
    }
}
