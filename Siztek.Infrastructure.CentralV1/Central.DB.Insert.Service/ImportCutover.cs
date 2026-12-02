using System.Data;
using System.Globalization;
using CsvHelper;
using CsvHelper.Configuration;
using Microsoft.Data.SqlClient;

namespace Central.DB.Insert.Service;

public partial class Worker
{
    // One immutable identity across the incoming folder, every CSV row and SQL registration.
    // A reset epoch is not required when telemetry is explicitly reinitialized.
    private async Task<bool> AdmitRegisteredCollectorPacketAsync(string file, string incoming,
        string errors, string connectionString, CancellationToken token)
    {
        Guid collector;
        try
        {
            collector = ValidatePacketCollector(file, Path.GetFileName(Path.GetDirectoryName(file)));
        }
        catch (Exception ex) when (ex is InvalidDataException or CsvHelperException)
        {
            string quarantined = MovePreservingRelativePath(file, incoming, errors);
            logger.LogWarning(ex, "CSV CollectorID mismatch or invalid packet quarantined: {File}", quarantined);
            return false;
        }

        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(token);
        const string sql = """
SELECT COUNT(1)
FROM dbo.Collectors co
JOIN dbo.Sites s ON s.SiteId=co.SiteId
JOIN dbo.Customers c ON c.CustomerId=s.CustomerId
WHERE co.CollectorId=@Collector AND co.IsActive=1 AND s.IsActive=1 AND c.IsActive=1;
""";
        await using var command = new SqlCommand(sql, connection);
        command.Parameters.Add("@Collector", SqlDbType.UniqueIdentifier).Value = collector;
        int count = Convert.ToInt32(await command.ExecuteScalarAsync(token), CultureInfo.InvariantCulture);
        if (count > 0) return true;

        string rejected = MovePreservingRelativePath(file, incoming, errors);
        logger.LogWarning("CSV Collector is not registered/active: {Collector}; file: {File}", collector, rejected);
        return false;
    }

    internal static Guid ValidatePacketCollector(string file, string? folder)
    {
        if (!Guid.TryParse(folder, out Guid collector) || collector == Guid.Empty)
            throw new InvalidDataException("Incoming Collector folder is invalid.");

        using var input = new StreamReader(file);
        using var csv = new CsvReader(input, new CsvConfiguration(CultureInfo.InvariantCulture)
        {
            DetectColumnCountChanges = true,
            TrimOptions = TrimOptions.Trim
        });
        ReadRequiredHeader(csv, "CollectorID");
        int collectorIndex = Array.FindIndex(csv.HeaderRecord!,
            name => name.Equals("CollectorID", StringComparison.OrdinalIgnoreCase));
        bool hasRows = false;
        while (csv.Read())
        {
            hasRows = true;
            if (!Guid.TryParse(csv.GetField(collectorIndex), out Guid rowCollector) || rowCollector != collector)
                throw new InvalidDataException("CSV CollectorID does not match incoming folder.");
        }
        if (!hasRows) throw new InvalidDataException("CSV contains no data rows.");
        return collector;
    }
}
