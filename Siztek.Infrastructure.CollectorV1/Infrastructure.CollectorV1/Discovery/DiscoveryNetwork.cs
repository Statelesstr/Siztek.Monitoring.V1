using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;

namespace Siztek.Infrastructure.Collector.Discovery;

internal sealed class DiscoveryNetwork : IDisposable
{
    private readonly HttpClient _http;
    public DiscoveryNetwork()
    {
        // Legacy on-prem BMC/ESXi devices frequently use self-signed certificates.
        // Matches the V1 Collector discovery behavior; enable certificate pinning in a later hardening release.
        var handler = new HttpClientHandler { ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator, AllowAutoRedirect = false };
        _http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(60) };
        _http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("SiztekCollector", "0.5"));
    }

    public async Task<bool> IsPortOpenAsync(string ip, int port, int timeoutMs, CancellationToken ct)
    {
        using var client = new TcpClient();
        try
        {
            Task connect = client.ConnectAsync(ip, port);
            Task delay = Task.Delay(timeoutMs, ct);
            return await Task.WhenAny(connect, delay) == connect && client.Connected;
        }
        catch { return false; }
    }

    public async Task<HttpProbe> GetAsync(string url, CancellationToken ct, string? user = null, string? password = null)
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            if (!string.IsNullOrWhiteSpace(user) && password is not null)
                req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Basic",
                    Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes($"{user}:{password}")));
            using HttpResponseMessage r = await _http.SendAsync(req, HttpCompletionOption.ResponseContentRead, ct);
            string body = await r.Content.ReadAsStringAsync(ct);
            if (body.Length > 250_000) body = body[..250_000];
            return new HttpProbe((int)r.StatusCode, body, string.Join("\n", r.Headers.Select(x => $"{x.Key}: {string.Join(",", x.Value)}")), r.Headers.Server?.ToString() ?? string.Empty);
        }
        catch (Exception ex) { return new HttpProbe(0, string.Empty, string.Empty, string.Empty, ex.Message); }
    }

    public static IEnumerable<string> GetDefault24Subnets()
    {
        string? configured = Environment.GetEnvironmentVariable("SIZTEK_DISCOVERY_SUBNETS");
        if (string.IsNullOrWhiteSpace(configured))
        {
            var approved = Siztek.Infrastructure.Collector.Configuration.DiscoverySubnetScope.Read();
            if (approved.Count > 0) return approved;
        }
        if (!string.IsNullOrWhiteSpace(configured))
            return configured.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(x => x.EndsWith(".0/24", StringComparison.OrdinalIgnoreCase) ? x[..^5] : x.TrimEnd('.'))
                .Distinct(StringComparer.OrdinalIgnoreCase);

        return Dns.GetHostAddresses(Dns.GetHostName())
            .Where(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a))
            .Select(a => string.Join('.', a.ToString().Split('.').Take(3)))
            .Distinct();
    }

    public static IEnumerable<string> GetPrefix16Subnets(string prefix)
    {
        string[] octets = prefix.Split('.');
        if (octets.Length != 2 || octets.Any(o => !byte.TryParse(o, out _)))
            throw new ArgumentException("Geçersiz IP öneki. Örnek: 172.16", nameof(prefix));
        for (int third = 0; third <= 255; third++)
            yield return $"{octets[0]}.{octets[1]}.{third}";
    }

    // Matches the /24 networks scanned by the V1 discovery engine.
    // Do not infer that every private IP belongs to the customer's monitored network.
    public static bool IsInScanned24Subnet(string? ip, IReadOnlySet<string> subnets)
    {
        if (string.IsNullOrWhiteSpace(ip) || !IPAddress.TryParse(ip, out var address) ||
            address.AddressFamily != AddressFamily.InterNetwork) return false;
        var bytes = address.GetAddressBytes();
        return subnets.Contains($"{bytes[0]}.{bytes[1]}.{bytes[2]}");
    }

    public void Dispose() => _http.Dispose();
}

internal sealed record HttpProbe(int StatusCode, string Body, string Headers, string Server, string Error = "")
{
    public string AllText => Body + "\n" + Headers;
}
