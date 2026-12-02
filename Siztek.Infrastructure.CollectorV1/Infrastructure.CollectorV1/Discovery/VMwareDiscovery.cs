using System.Net;
using System.Security;
using System.Text;
using System.Xml.Linq;
using Siztek.Infrastructure.Collector.Models;
using Siztek.Infrastructure.Collector.Security;

namespace Siztek.Infrastructure.Collector.Discovery;

public sealed class VMwareDiscovery
{
    private readonly ILogger<VMwareDiscovery> _logger;
    private readonly CredentialStore _credentials;
    public VMwareDiscovery(ILogger<VMwareDiscovery> logger, CredentialStore credentials)
    {
        _logger = logger;
        _credentials = credentials;
    }

    internal async Task<DiscoveryItem?> ProbeAsync(string ip, string openPorts, DiscoveryNetwork net, CancellationToken ct)
    {
        HttpProbe p = await net.GetAsync($"https://{ip}/sdk/vimService.wsdl", ct);
        bool wsdlFound = p.StatusCode == 200 &&
            (p.Body.Contains("urn:vim25", StringComparison.OrdinalIgnoreCase) ||
             p.Body.Contains("VimService", StringComparison.OrdinalIgnoreCase));
        // Some ESXi/vCenter versions deny unauthenticated WSDL while permitting
        // the authenticated SOAP API used by the monitor and Configurator.
        if (!wsdlFound &&
            (!_credentials.TryGetVMware(ip, out var credential) ||
             !await VerifySoapLoginAsync(ip, credential, ct))) return null;

        _logger.LogInformation("VMware vSphere API bulundu: {IP}", ip);
        return new DiscoveryItem
        {
            IPAddress = ip, Category = "VMware ESXi", Vendor = "VMware", Product = "ESXi/vCenter API Endpoint",
            Protocol = "VMware vSphere API", Endpoint = "/sdk/vimService.wsdl", Confidence = "Confirmed",
            Evidence = wsdlFound ? "vimService WSDL/urn:vim25 detected" : "Authenticated VMware SOAP API", OpenPorts = openPorts, CredentialRequired = true,
            DiscoverySource = "VMwareAPI"
        };
    }

    private static async Task<bool> VerifySoapLoginAsync(string endpoint, VMwareCredential credential, CancellationToken ct)
    {
        using var handler = new HttpClientHandler
        {
            UseCookies = true,
            CookieContainer = new CookieContainer(),
            ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
        };
        using var http = new HttpClient(handler)
        {
            BaseAddress = new Uri($"https://{endpoint}"),
            Timeout = TimeSpan.FromSeconds(20)
        };
        async Task<XDocument> SoapAsync(string body)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "/sdk/");
            request.Content = new StringContent(
                $"<Envelope xmlns=\"http://schemas.xmlsoap.org/soap/envelope/\"><Body>{body}</Body></Envelope>",
                Encoding.UTF8, "text/xml");
            request.Headers.TryAddWithoutValidation("SOAPAction", "urn:vim25/6.5");
            using var response = await http.SendAsync(request, ct);
            if (!response.IsSuccessStatusCode) return new XDocument(new XElement("Fault"));
            return XDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        }

        string? sessionManager = null;
        try
        {
            XDocument content = await SoapAsync(
                "<RetrieveServiceContent xmlns=\"urn:vim25\"><_this type=\"ServiceInstance\">ServiceInstance</_this></RetrieveServiceContent>");
            if (content.Descendants().Any(x => x.Name.LocalName == "Fault")) return false;
            sessionManager = content.Descendants().FirstOrDefault(x => x.Name.LocalName == "sessionManager")?.Value;
            if (string.IsNullOrWhiteSpace(sessionManager)) return false;
            string user = SecurityElement.Escape(credential.UserName) ?? string.Empty;
            string password = SecurityElement.Escape(credential.Password) ?? string.Empty;
            XDocument login = await SoapAsync(
                $"<Login xmlns=\"urn:vim25\"><_this type=\"SessionManager\">{SecurityElement.Escape(sessionManager)}</_this>" +
                $"<userName>{user}</userName><password>{password}</password></Login>");
            return !login.Descendants().Any(x => x.Name.LocalName == "Fault");
        }
        finally
        {
            if (!string.IsNullOrWhiteSpace(sessionManager))
            {
                try
                {
                    await SoapAsync($"<Logout xmlns=\"urn:vim25\"><_this type=\"SessionManager\">{SecurityElement.Escape(sessionManager)}</_this></Logout>");
                }
                catch { /* best effort */ }
            }
        }
    }

}
