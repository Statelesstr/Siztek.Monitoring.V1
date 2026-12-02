using System.Net;
using Siztek.Infrastructure.Collector.Storage;
using System.Security;
using System.Text;
using System.Xml.Linq;
using Siztek.Infrastructure.Collector.Models;

namespace Siztek.Infrastructure.Collector.Monitoring;

// vSphere SOAP collector. It deliberately collects hypervisor/VM/datastore data only;
// physical server health remains the Server Hardware/Redfish module's responsibility.
public sealed class VMwareMonitor
{
    private readonly ILogger<VMwareMonitor> _logger;
    public VMwareMonitor(ILogger<VMwareMonitor> logger) => _logger = logger;

    public async Task<VMwareCollectionResult> CollectAsync(string endpoint, VMwareCredential credential, bool collectEvents, CancellationToken token, EventWindow? window = null)
    {

        using var handler = new HttpClientHandler
        {
            UseCookies = true,
            CookieContainer = new CookieContainer(),
            ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
        };
        return await CollectWithTransportAsync(endpoint, credential, collectEvents, token, handler, window);
    }

    internal async Task<VMwareCollectionResult> CollectWithTransportAsync(string endpoint, VMwareCredential credential,
        bool collectEvents, CancellationToken token, HttpMessageHandler transport, EventWindow? window = null)
    {
        var result = new VMwareCollectionResult();
        using var client = new HttpClient(transport, disposeHandler: false) { BaseAddress = new Uri($"https://{endpoint}"), Timeout = TimeSpan.FromSeconds(60) };

        static string Esc(string s) => SecurityElement.Escape(s) ?? string.Empty;
        async Task<XDocument> Soap(string body)
        {
            string envelope = $"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Envelope xmlns=\"http://schemas.xmlsoap.org/soap/envelope/\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"><Body>{body}</Body></Envelope>";
            using var req = new HttpRequestMessage(HttpMethod.Post, "/sdk/");
            req.Content = new StringContent(envelope, Encoding.UTF8, "text/xml");
            req.Headers.TryAddWithoutValidation("SOAPAction", "urn:vim25/6.5");
            using var resp = await client.SendAsync(req, token);
            string xml = await resp.Content.ReadAsStringAsync(token);
            XDocument doc = XDocument.Parse(xml);
            var fault = doc.Descendants().FirstOrDefault(x => x.Name.LocalName == "Fault");
            if (!resp.IsSuccessStatusCode || fault != null)
                throw new InvalidOperationException("VMware SOAP Fault: " + (doc.Descendants().FirstOrDefault(x => x.Name.LocalName == "faultstring")?.Value ?? $"HTTP {(int)resp.StatusCode}"));
            return doc;
        }

        string Val(XElement obj, string prop) => obj.Elements().Where(x => x.Name.LocalName == "propSet")
            .FirstOrDefault(p => p.Elements().FirstOrDefault(x => x.Name.LocalName == "name")?.Value == prop)?
            .Elements().FirstOrDefault(x => x.Name.LocalName == "val")?.Value?.Trim() ?? string.Empty;

        var sc = await Soap("<RetrieveServiceContent xmlns=\"urn:vim25\"><_this type=\"ServiceInstance\">ServiceInstance</_this></RetrieveServiceContent>");
        string Get(string n) => sc.Descendants().FirstOrDefault(x => x.Name.LocalName == n)?.Value?.Trim() ?? string.Empty;
        string sessionManager = Get("sessionManager"), propertyCollector = Get("propertyCollector"), viewManager = Get("viewManager"), rootFolder = Get("rootFolder"), eventManager = Get("eventManager");
        await Soap($"<Login xmlns=\"urn:vim25\"><_this type=\"SessionManager\">{Esc(sessionManager)}</_this><userName>{Esc(credential.UserName)}</userName><password>{Esc(credential.Password)}</password></Login>");

        async Task<string> CreateView(string type)
        {
            var d = await Soap($"<CreateContainerView xmlns=\"urn:vim25\"><_this type=\"ViewManager\">{Esc(viewManager)}</_this><container type=\"Folder\">{Esc(rootFolder)}</container><type>{type}</type><recursive>true</recursive></CreateContainerView>");
            return d.Descendants().FirstOrDefault(x => x.Name.LocalName == "returnval")?.Value?.Trim()
                   ?? throw new InvalidOperationException($"CreateContainerView({type}) returned no MOR.");
        }

        async Task<List<XElement>> Retrieve(string type, string view, params string[] paths)
        {
            string pathXml = string.Join("", paths.Select(p => $"<pathSet>{Esc(p)}</pathSet>"));
            string body = $@"<RetrievePropertiesEx xmlns=""urn:vim25""><_this type=""PropertyCollector"">{Esc(propertyCollector)}</_this><specSet><propSet><type>{type}</type><all>false</all>{pathXml}</propSet><objectSet><obj type=""ContainerView"">{Esc(view)}</obj><skip>true</skip><selectSet xsi:type=""TraversalSpec""><name>view</name><type>ContainerView</type><path>view</path><skip>false</skip></selectSet></objectSet></specSet><options/></RetrievePropertiesEx>";
            var d = await Soap(body);
            var list = d.Descendants().Where(x => x.Name.LocalName == "objects").ToList();
            string continuation = d.Descendants().FirstOrDefault(x => x.Name.LocalName == "token")?.Value?.Trim() ?? string.Empty;
            while (!string.IsNullOrWhiteSpace(continuation))
            {
                var next = await Soap($"<ContinueRetrievePropertiesEx xmlns=\"urn:vim25\"><_this type=\"PropertyCollector\">{Esc(propertyCollector)}</_this><token>{Esc(continuation)}</token></ContinueRetrievePropertiesEx>");
                list.AddRange(next.Descendants().Where(x => x.Name.LocalName == "objects"));
                continuation = next.Descendants().FirstOrDefault(x => x.Name.LocalName == "token")?.Value?.Trim() ?? string.Empty;
            }
            return list;
        }

        DateTimeOffset collectedAt = DateTimeOffset.Now;
        string hostView = await CreateView("HostSystem");
        var hosts = await Retrieve("HostSystem", hostView, "name", "summary", "runtime.inMaintenanceMode", "hardware.cpuInfo", "hardware.memorySize", "hardware.systemInfo.uuid", "datastore", "runtime.connectionState");
        bool direct = Get("apiType") == "HostAgent";
        result.DirectHost = direct;
        string sourceId = Get("instanceUuid");
        var hostEndpoints = hosts.Where(host => !string.IsNullOrWhiteSpace(ObjectReference(host)))
            .ToDictionary(ObjectReference, host => direct ? endpoint :
                ScopedHostEndpoint(endpoint, sourceId, ObjectReference(host), Val(host, "hardware.systemInfo.uuid")));
        if (hostEndpoints.Values.Distinct(StringComparer.OrdinalIgnoreCase).Count() != hostEndpoints.Count)
            throw new InvalidOperationException("VMware endpoint returned duplicate physical host identities.");
        string? ResolveHost(string reference) => hostEndpoints.TryGetValue(reference, out string? key) ? key :
            direct && hostEndpoints.Count == 1 ? hostEndpoints.Values.Single() : null;

        string vmView = await CreateView("VirtualMachine");
        var vms = await Retrieve("VirtualMachine", vmView, "name", "runtime.host", "config.instanceUuid", "runtime.powerState", "config.hardware.numCPU", "config.hardware.memoryMB", "guest.toolsRunningStatus", "guest.guestFullName", "summary.quickStats.uptimeSeconds");
        foreach (var v in vms)
        {
            string? host = ResolveHost(Val(v, "runtime.host"));
            if (host is null) continue;
            result.Metrics.Add(new VMwareMetricRow { Timestamp=collectedAt, Endpoint=host, RecordType="VirtualMachine",
                ObjectId=StableObjectId(Val(v, "config.instanceUuid"), ObjectReference(v)), ObjectName=Val(v,"name"), PowerState=Val(v,"runtime.powerState"), Vcpu=Val(v,"config.hardware.numCPU"), AssignedMemoryMB=Val(v,"config.hardware.memoryMB"), ToolsStatus=Val(v,"guest.toolsRunningStatus"), GuestOS=Val(v,"guest.guestFullName"), UptimeSeconds=Val(v,"summary.quickStats.uptimeSeconds") });

        }

        string dsView = await CreateView("Datastore");
        var dss = await Retrieve("Datastore", dsView, "name", "summary");
        foreach (var d in dss)
        {
            var summary = d.Elements().Where(x=>x.Name.LocalName=="propSet").FirstOrDefault(p=>p.Elements().Any(x=>x.Name.LocalName=="name" && x.Value=="summary"))?.Elements().FirstOrDefault(x=>x.Name.LocalName=="val");
            string D(string n) => summary?.Descendants().FirstOrDefault(x=>x.Name.LocalName==n)?.Value ?? string.Empty;
            string dsReference = ObjectReference(d);
            var attached = hosts.Where(host => direct || host.Descendants().Any(node =>
                node.Name.LocalName == "ManagedObjectReference" && node.Value == dsReference));
            foreach (var host in attached)
            {
                if (!hostEndpoints.TryGetValue(ObjectReference(host), out string? hostKey)) continue;
                result.Metrics.Add(new VMwareMetricRow { Timestamp=collectedAt, Endpoint=hostKey, RecordType="Datastore",
                    ObjectId=dsReference, ObjectName=Val(d,"name"), CapacityBytes=D("capacity"), FreeBytes=D("freeSpace"), Accessible=D("accessible") });
        }

        }
        foreach (var h in hosts)
        {
            var summary = h.Elements().Where(x=>x.Name.LocalName=="propSet").FirstOrDefault(p=>p.Elements().Any(x=>x.Name.LocalName=="name" && x.Value=="summary"))?.Elements().FirstOrDefault(x=>x.Name.LocalName=="val");
            string D(string n) => summary?.Descendants().FirstOrDefault(x=>x.Name.LocalName==n)?.Value ?? string.Empty;
            string cpuHz = Val(h,"hardware.cpuInfo"); // complex value fallback handled below
            var cpuProp = h.Elements().Where(x=>x.Name.LocalName=="propSet").FirstOrDefault(p=>p.Elements().Any(x=>x.Name.LocalName=="name" && x.Value=="hardware.cpuInfo"))?.Elements().FirstOrDefault(x=>x.Name.LocalName=="val");
            long hz = 0; int threads = 0;
            long.TryParse(cpuProp?.Descendants().FirstOrDefault(x=>x.Name.LocalName=="hz")?.Value, out hz);
            int.TryParse(cpuProp?.Descendants().FirstOrDefault(x=>x.Name.LocalName=="numCpuThreads")?.Value, out threads);
            string cpuTotalMHz = hz > 0 && threads > 0 ? ((hz / 1_000_000d) * threads).ToString("0", System.Globalization.CultureInfo.InvariantCulture) : string.Empty;
            long memoryBytes = 0; long.TryParse(Val(h,"hardware.memorySize"), out memoryBytes);
            string memoryTotalMB = memoryBytes > 0 ? (memoryBytes / 1024d / 1024d).ToString("0", System.Globalization.CultureInfo.InvariantCulture) : string.Empty;
            if (!hostEndpoints.TryGetValue(ObjectReference(h), out string? hostEndpoint)) continue;
            result.Metrics.Add(new VMwareMetricRow { Timestamp=collectedAt, Endpoint=hostEndpoint, RecordType="HostSystem", ObjectName=ResolveHostName(Val(h,"name"), endpoint), ESXiVersion=D("version"), ESXiBuild=D("build"), CpuUsageMHz=D("overallCpuUsage"), CpuTotalMHz=cpuTotalMHz, MemoryUsageMB=D("overallMemoryUsage"), MemoryTotalMB=memoryTotalMB, UptimeSeconds=D("uptime"), MaintenanceMode=Val(h,"runtime.inMaintenanceMode"), OverallStatus=D("overallStatus") });
        }

        result.CompleteInventorySnapshot = hostEndpoints.Count > 0 && hostEndpoints.Count == hosts.Count &&
            hostEndpoints.Values.Distinct(StringComparer.OrdinalIgnoreCase).Count() == hosts.Count &&
            (direct ? hosts.Count == 1 : Get("apiType") == "VirtualCenter") &&
            hosts.All(host => Val(host, "runtime.connectionState") == "connected") &&
            vms.All(vm => ResolveHost(Val(vm, "runtime.host")) is not null) &&
            dss.All(ds => !string.IsNullOrWhiteSpace(ObjectReference(ds)) && result.Metrics.Any(row =>
                row.RecordType == "Datastore" && row.ObjectId == ObjectReference(ds))) &&
            !vms.Concat(dss).Concat(hosts).Any(row => row.Descendants().Any(node => node.Name.LocalName == "missingSet"));

        if (collectEvents)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(eventManager))
                    throw new InvalidOperationException("VMware EventManager is unavailable.");
                string begin = (window?.Start ?? collectedAt.AddDays(-1)).UtcDateTime.ToString("O");
                string end = (window?.End ?? collectedAt).UtcDateTime.ToString("O");
                var ec = await Soap($"<CreateCollectorForEvents xmlns=\"urn:vim25\"><_this type=\"EventManager\">{Esc(eventManager)}</_this><filter><time><beginTime>{begin}</beginTime><endTime>{end}</endTime></time></filter></CreateCollectorForEvents>");
                string mor = ec.Descendants().FirstOrDefault(x => x.Name.LocalName == "returnval")?.Value?.Trim() ?? string.Empty;
                if (string.IsNullOrWhiteSpace(mor))
                    throw new InvalidOperationException("VMware did not return an event collector.");
                {
                    try
                    {
                        while (true)
                        {
                            var er = await Soap($"<ReadNextEvents xmlns=\"urn:vim25\"><_this type=\"EventHistoryCollector\">{Esc(mor)}</_this><maxCount>100</maxCount></ReadNextEvents>");
                            var page = er.Descendants().Where(x => x.Name.LocalName == "returnval").ToArray();
                            if (page.Length == 0) break;
                            foreach (var e in page)
                            {
                                string E(string n) => e.Descendants().FirstOrDefault(x => x.Name.LocalName == n)?.Value?.Trim() ?? string.Empty;
                                string type = e.Attribute(XName.Get("type", "http://www.w3.org/2001/XMLSchema-instance"))?.Value ?? e.Name.LocalName;
                                string obj = E("vm"); if (string.IsNullOrWhiteSpace(obj)) obj = E("host"); if (string.IsNullOrWhiteSpace(obj)) obj = E("ds");
                                string message = E("fullFormattedMessage");
                                string severitySource = $"{type} {message}";
            
                                string sev =
                                    ContainsAny(severitySource, "critical", "fatal", "panic", "emergency", "alert")
                                        ? "Critical"
                                        : ContainsAny(severitySource, "error", "failed", "failure", "fault")
                                            ? "Error"
                                            : ContainsAny(severitySource, "warning", "warn", "degraded", "degrade")
                                                ? "Warning"
                                                : "Info";
            
                                // Operational/normal VMware events are intentionally not forwarded.
                                if (sev == "Info")
                                    continue;
            
                                DateTimeOffset ts = DateTimeOffset.TryParse(E("createdTime"), out var parsed) ? parsed : collectedAt;
                                string? host = ResolveHost(FindEventHost(e));
                                if (host is null)
                                {
                                    _logger.LogWarning("VMware event {EventKey} has no resolvable host at {Endpoint}.", E("key"), endpoint);
                                    continue;
                                }
                                result.Events.Add(new VMwareEventRow { Timestamp=ts, Endpoint=host, EventKey=E("key"), EventType=type, Severity=sev, UserName=E("userName"), ObjectName=obj, Message=message });
                            }
                        }
                    }
                    finally
                    {
                        try { await Soap($"<DestroyCollector xmlns=\"urn:vim25\"><_this type=\"EventHistoryCollector\">{Esc(mor)}</_this></DestroyCollector>"); } catch { }
                    }
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                // Metrics are already collected: publish those independently. Do not
                // advance the event checkpoint; a later scan may retry the same window.
                result.Events.Clear();
                result.EventsCollectedSuccessfully = false;
                result.EventCollectionError = ex.Message;
                _logger.LogWarning(ex, "VMware event query failed at {Endpoint}; metrics remain available.", endpoint);
            }
        }

        _logger.LogInformation("VMware {Endpoint}: Host {Hosts}, VM {VMs}, Datastore {Datastores}, Event {Events}", endpoint, hosts.Count, vms.Count, dss.Count, result.Events.Count);
        return result;
    }
    internal static string ObjectReference(XElement result) =>
        result.Elements().FirstOrDefault(node => node.Name.LocalName == "obj")?.Value.Trim() ?? "";

    internal static string FindEventHost(XElement entry) =>
        entry.Elements().FirstOrDefault(node => node.Name.LocalName == "host")?.Elements()
            .FirstOrDefault(node => node.Name.LocalName == "host")?.Value.Trim() ?? "";

    internal static string StableObjectId(string uuid, string reference) =>
        Guid.TryParse(uuid, out Guid parsed) && parsed != Guid.Empty ? parsed.ToString("D") : reference;

    internal static string ScopedHostEndpoint(string endpoint, string source, string hostReference, string uuid)
    {
        string identity = StableObjectId(uuid, source + "/" + hostReference);
        byte[] hash = System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(identity));
        return endpoint + "#" + Convert.ToHexString(hash)[..32];
    }

    internal static string ResolveHostName(string apiName, string endpoint)
    {
        string name = apiName.Trim().TrimEnd('.');
        if (Uri.CheckHostName(name) == UriHostNameType.Dns &&
            !name.Equals("localhost", StringComparison.OrdinalIgnoreCase) &&
            !name.StartsWith("localhost.", StringComparison.OrdinalIgnoreCase))
            return name;
        return endpoint;
    }

    private static bool ContainsAny(string value, params string[] terms) =>
        terms.Any(term => value.Contains(term, StringComparison.OrdinalIgnoreCase));

}
