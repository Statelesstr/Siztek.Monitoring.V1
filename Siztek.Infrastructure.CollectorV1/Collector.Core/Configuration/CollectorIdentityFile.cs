using System.Globalization;
using System.Text;

namespace Siztek.Infrastructure.Collector.Configuration;

/// <summary>Parses the exact Central ConfigVersion=1 key=value TXT identity format.</summary>
public sealed record CollectorIdentityFile(
    int ConfigVersion, int CustomerId, string CustomerName,
    int SiteId, string SiteName, Guid CollectorId, string CollectorName)
{
    public static CollectorIdentityFile Read(string path)
    {
        if (!File.Exists(path)) throw new FileNotFoundException("TXT dosyası bulunamadı.", path);
        if (!string.Equals(Path.GetExtension(path), ".txt", StringComparison.OrdinalIgnoreCase))
            throw new FormatException("Lütfen Central tarafından üretilmiş .txt dosyasını seçin.");
        if (new FileInfo(path).Length > 64 * 1024)
            throw new FormatException("Kimlik TXT dosyası beklenenden büyük.");
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in File.ReadAllLines(path, Encoding.UTF8))
        {
            string trimmed = line.Trim().TrimStart('\uFEFF');
            if (trimmed.Length == 0) continue;
            int sep = trimmed.IndexOf('=');
            if (sep <= 0) throw new FormatException("Geçersiz TXT satırı: " + trimmed);
            string key = trimmed[..sep].Trim();
            if (!values.TryAdd(key, trimmed[(sep + 1)..].Trim()))
                throw new FormatException("Tekrarlanan TXT alanı: " + key);
        }
        string Need(string key) =>
            values.TryGetValue(key, out string? value) && !string.IsNullOrWhiteSpace(value)
                ? value : throw new FormatException("TXT içinde eksik alan: " + key);
        if (!int.TryParse(Need("ConfigVersion"), NumberStyles.None, CultureInfo.InvariantCulture, out int version) || version != 1)
            throw new FormatException("Desteklenmeyen ConfigVersion. Beklenen: 1.");
        if (!int.TryParse(Need("CustomerId"), NumberStyles.None, CultureInfo.InvariantCulture, out int customerId) || customerId <= 0 ||
            !int.TryParse(Need("SiteId"), NumberStyles.None, CultureInfo.InvariantCulture, out int siteId) || siteId <= 0)
            throw new FormatException("CustomerId ve SiteId pozitif tam sayı olmalı.");
        if (!Guid.TryParse(Need("CollectorId"), out Guid collectorId) || collectorId == Guid.Empty)
            throw new FormatException("CollectorId geçerli bir GUID olmalı.");
        string customerName = Need("CustomerName"), siteName = Need("SiteName"), collectorName = Need("CollectorName");
        return new(version, customerId, customerName, siteId, siteName, collectorId, collectorName);
    }
}
