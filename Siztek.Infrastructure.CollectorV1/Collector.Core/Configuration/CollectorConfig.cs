using System.Text;
using System.Text.Json;

namespace Siztek.Infrastructure.Collector.Configuration;

public sealed class CollectorConfig
{
    public string CollectorId { get; set; } = string.Empty;
    // Central-generated identity metadata (CSV/SFTP compatibility fields remain unchanged).
    public int? CustomerId { get; set; }
    public string CustomerName { get; set; } = string.Empty;
    public int? SiteId { get; set; }
    public string SiteName { get; set; } = string.Empty;
    public string CollectorName { get; set; } = string.Empty;
    // Site-specific IPv4 exclusions; valid public addresses must not be blocked globally.
    public List<string> IgnoredAdditionalIpAddresses { get; set; } = new();
    public int? ConfigVersion { get; set; }
    public string CustomerCode { get; set; } = string.Empty;
    public string SiteCode { get; set; } = string.Empty;
    public CentralConfig Central { get; set; } = new();
}

public sealed class CentralConfig
{
    public string Host { get; set; } = string.Empty;
    public int Port { get; set; } = 22;
    public string RemoteRoot { get; set; } = "/Incoming";
    public int UploadIntervalSeconds { get; set; } = 30;
}

public static class CollectorConfigStore
{
    public static string RootPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Siztek", "InfrastructureCollector");
    public static string ConfigDirectory => Path.Combine(RootPath, "Config");
    public static string ConfigPath => Path.Combine(ConfigDirectory, "collector.json");
    public static string LegacyCollectorIdPath => Path.Combine(RootPath, "collector.id");

    public static CollectorConfig? Load()
    {
        try
        {
            if (!File.Exists(ConfigPath)) return null;
            return JsonSerializer.Deserialize<CollectorConfig>(File.ReadAllText(ConfigPath), new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        }
        catch { return null; }
    }

    public static void Save(CollectorConfig config)
    {
        Directory.CreateDirectory(ConfigDirectory);
        string temp = ConfigPath + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(config, new JsonSerializerOptions { WriteIndented = true }), new UTF8Encoding(false));
        File.Move(temp, ConfigPath, true);
    }

    public static string GetOrCreateCollectorId()
    {
        CollectorConfig? cfg = Load();
        if (cfg != null && Guid.TryParse(cfg.CollectorId, out _)) return cfg.CollectorId;
        if (File.Exists(ConfigPath))
            throw new InvalidDataException("Existing collector.json has no valid CollectorId; refusing to create a replacement identity.");
        if (File.Exists(LegacyCollectorIdPath))
        {
            string legacy = File.ReadAllText(LegacyCollectorIdPath).Trim();
            if (Guid.TryParse(legacy, out _)) return legacy;
        }
        string id = Guid.NewGuid().ToString("D");
        Directory.CreateDirectory(RootPath);
        File.WriteAllText(LegacyCollectorIdPath, id, new UTF8Encoding(false));
        return id;
    }
}
