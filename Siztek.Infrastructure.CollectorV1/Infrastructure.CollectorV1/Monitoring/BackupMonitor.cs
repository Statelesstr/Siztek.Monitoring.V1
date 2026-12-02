using Siztek.Infrastructure.Collector.Models;
using Siztek.Infrastructure.Collector.Monitoring.Providers;

namespace Siztek.Infrastructure.Collector.Monitoring;

public sealed class BackupMonitor
{
    private readonly ILogger<BackupMonitor> _logger;
    private readonly VeeamBackupProvider _veeam;
    private static readonly object DebugFileLock = new();

    public BackupMonitor(ILogger<BackupMonitor> logger, VeeamBackupProvider veeam)
    {
        _logger = logger;
        _veeam = veeam;
    }

    public async Task<List<BackupSessionSnapshot>> CollectAsync(
        IEnumerable<DiscoveredServer> activeServers,
        CancellationToken cancellationToken)
    {
        var sessions = new List<BackupSessionSnapshot>();
        List<DiscoveredServer> servers = activeServers.ToList();

        foreach (DiscoveredServer server in servers)
        {
            if (cancellationToken.IsCancellationRequested)
                break;

            string target = string.IsNullOrWhiteSpace(server.Fqdn) ? server.HostName : server.Fqdn;
            bool isCandidate;
            try
            {
                isCandidate = _veeam.IsCandidate(server);
                WriteBackupDebug("IS_CANDIDATE", server, $"Result={isCandidate}");
            }
            catch (Exception ex)
            {
                WriteBackupDebug("CANDIDATE_ERROR", server, ex.GetType().Name + ": " + ex.Message);
                _logger.LogWarning(ex, "Veeam aday kontrolu basarisiz: {Server}", target);
                continue;
            }

            if (!isCandidate)
                continue;
            _logger.LogInformation("Backup platformu bulundu: {Server} | Provider: Veeam", target);

            BackupCollectionResult result;
            try
            {
                WriteBackupDebug("COLLECT_START", server, "Veeam veri toplama basladi");
                result = await _veeam.CollectAsync(server, servers, cancellationToken);
                WriteBackupDebug("COLLECT_RESULT", server,
                    $"Status={result.Status}; Provider={result.Provider}; Sessions={result.Sessions.Count}; Error={result.Error}");
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                WriteBackupDebug("COLLECT_ERROR", server, ex.GetType().Name + ": " + ex.Message);
                _logger.LogWarning(ex, "Veeam veri toplama hatasi: {Server}", target);
                continue;
            }

            if (!string.Equals(result.Status, "Active", StringComparison.OrdinalIgnoreCase))
            {
                _logger.LogWarning(
                    "Backup monitoring devreye alinamadi: {Server} | Provider {Provider} | Status {Status} | {Error}",
                    target, result.Provider, result.Status, result.Error);
                continue;
            }

            _logger.LogInformation(
                "Backup monitoring ACTIVE: {Server} | Provider {Provider} {Version} | Server/Object kaydi {Count}",
                target, result.Provider, result.ProviderVersion, result.Sessions.Count);

            sessions.AddRange(result.Sessions);
        }

        return sessions;
    }

    // Diagnostic only: local file under Data\Errors, never in Outbox or Sent.
    // No usernames, passwords or credential objects are logged.
    private void WriteBackupDebug(string stage, DiscoveredServer server, string details)
    {
        try
        {
            string directory = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Siztek", "InfrastructureCollector", "Data", "Errors");
            string path = Path.Combine(directory,
                $"Backup_Debug_{DateTime.Now:yyyy-MM-dd}.csv");

            static string Csv(string value) => "\"" +
                (value ?? string.Empty).Replace("\"", "\"\"").Replace("\r", " ").Replace("\n", " ") + "\"";

            lock (DebugFileLock)
            {
                Directory.CreateDirectory(directory);
                if (!File.Exists(path))
                    File.AppendAllText(path, "Timestamp,Stage,Server,IP,Details" + Environment.NewLine);
                File.AppendAllText(path,
                    string.Join(",", Csv(DateTimeOffset.Now.ToString("O")), Csv(stage),
                        Csv(server.Fqdn ?? server.HostName ?? string.Empty),
                        Csv(server.HostIp ?? string.Empty), Csv(details)) + Environment.NewLine);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Backup diagnostic CSV yazilamadi.");
        }
    }
}
