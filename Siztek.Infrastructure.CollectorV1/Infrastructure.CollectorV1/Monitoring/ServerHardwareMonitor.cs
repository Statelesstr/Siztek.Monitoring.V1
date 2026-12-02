using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Siztek.Infrastructure.Collector.Models;

namespace Siztek.Infrastructure.Collector.Monitoring;

// Generic Redfish collector: Dell iDRAC validated; HPE iLO / Lenovo XCC use the same standard Redfish paths.
public sealed class ServerHardwareMonitor
{
    private readonly ILogger<ServerHardwareMonitor> _logger;
    public ServerHardwareMonitor(ILogger<ServerHardwareMonitor> logger) => _logger = logger;

    public async Task<ServerHardwareCollectionResult> CollectAsync(DiscoveryItem device, ServerHardwareCredential credential, bool deepScan, CancellationToken ct)
    {
        using var handler = new HttpClientHandler { AllowAutoRedirect = false, ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator };
        return await CollectWithTransportAsync(device, credential, deepScan, handler, ct);
    }

    public async Task<ServerHardwareCollectionResult> CollectWithTransportAsync(DiscoveryItem device, ServerHardwareCredential credential,
        bool deepScan, HttpMessageHandler transport, CancellationToken ct)
    {
        var result = new ServerHardwareCollectionResult();
        var failed = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        using var http = new HttpClient(transport, disposeHandler: false) { BaseAddress = new Uri($"https://{device.IPAddress}") };
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.ASCII.GetBytes($"{credential.UserName}:{credential.Password}")));
        http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        JsonDocument? root = await GetAsync(http, "/redfish/v1/", 20, false, failed, ct);
        if (root is null) { result.Error = "Redfish ServiceRoot okunamadi / authentication veya endpoint hatasi."; return result; }
        string systemsPath = Link(root.RootElement, "Systems", "/redfish/v1/Systems");
        JsonDocument? systems = await GetAsync(http, systemsPath, 20, false, failed, ct);
        string systemPath = systems is null ? string.Empty : FirstMember(systems.RootElement);
        if (string.IsNullOrWhiteSpace(systemPath)) { result.Error = "Redfish Systems endpoint bos."; return result; }
        JsonDocument? sys = await GetAsync(http, systemPath, 20, false, failed, ct);
        if (sys is null) { result.Error = "Redfish System bilgisi okunamadi."; return result; }

        JsonElement se = sys.RootElement;
        string host = Str(se, "HostName", Str(se, "Name"));
        string model = Str(se, "Model", device.Model);
        string tag = Str(se, "SKU", Str(se, "SerialNumber", device.ServiceTag));
        Add(result, device, host, model, tag, "System", "Overall Health", Health(se), State(se), $"Power={Str(se,"PowerState")}; BIOS={Str(se,"BiosVersion")}", endpoint: systemPath);

        if (se.TryGetProperty("ProcessorSummary", out JsonElement ps)) Add(result, device, host, model, tag, "CPU", "Processor Summary", Health(ps), State(ps), $"Count={Str(ps,"Count")}; Model={Str(ps,"Model")}", endpoint: systemPath);
        if (se.TryGetProperty("MemorySummary", out JsonElement ms)) Add(result, device, host, model, tag, "Memory", "Memory Summary", Health(ms), State(ms), $"TotalGiB={Str(ms,"TotalSystemMemoryGiB")}", endpoint: systemPath);

        // Fast scan always checks top-level Storage/Chassis/Manager health. Deep scan expands individual components.
        string storagePath = Link(se, "Storage", systemPath + "/Storage");
        await CollectStorage(http, result, failed, device, host, model, tag, storagePath, deepScan, ct);

        string chassisCollection = Link(root.RootElement, "Chassis", "/redfish/v1/Chassis");
        await CollectChassis(http, result, failed, device, host, model, tag, chassisCollection, deepScan, ct);

        string managerCollection = Link(root.RootElement, "Managers", "/redfish/v1/Managers");
        await CollectManagers(http, result, failed, device, host, model, tag, managerCollection, deepScan, ct);

        bool healthProblem = result.Rows.Any(r => r.Health.Equals("Warning", StringComparison.OrdinalIgnoreCase) || r.Health.Equals("Critical", StringComparison.OrdinalIgnoreCase));
        // CPU/DIMM health can change without changing System/ProcessorSummary health.
        // Read individual CPUs and DIMMs on every 5-minute pass; keep NIC enumeration on deep/problem passes.
        await CollectMembers(http, result, failed, device, host, model, tag, Link(se, "Processors", systemPath + "/Processors"), "CPU", ct);
        await CollectMembers(http, result, failed, device, host, model, tag, Link(se, "Memory", systemPath + "/Memory"), "Memory", ct);
        if (deepScan || healthProblem)
        {
            // NIC endpoints are not guaranteed on every Redfish implementation.
            if (HasLink(se, "NetworkInterfaces"))
                await CollectMembers(http, result, failed, device, host, model, tag, Link(se, "NetworkInterfaces", ""), "NIC", ct);
            if (HasLink(se, "EthernetInterfaces"))
                await CollectMembers(http, result, failed, device, host, model, tag, Link(se, "EthernetInterfaces", ""), "NIC", ct);
        }

        foreach ((string endpoint, string reason) in failed)
        {
            string category = CategoryFor(endpoint);
            string legacy = IsLegacy(model) ? "Legacy/slow BMC; " : string.Empty;
            Add(result, device, host, model, tag, category, "Collection Status", "Not Available", "", "", message: legacy + reason + "; endpoint could not be collected", endpoint: endpoint);
        }

        result.Status = failed.Count == 0 ? "Complete" : "Partial";
        Add(result, device, host, model, tag, "Monitoring", "Collection Result", result.Status, "", $"Rows={result.Rows.Count}", message: failed.Count == 0 ? "All requested hardware data collected." : $"Hardware data collected with {failed.Count} unavailable/failed endpoint(s).");
        return result;
    }

    private async Task CollectStorage(HttpClient http, ServerHardwareCollectionResult r, Dictionary<string,string> failed, DiscoveryItem d, string host, string model, string tag, string path, bool deep, CancellationToken ct)
    {
        JsonDocument? collection = await GetAsync(http, path, 6, true, failed, ct); if (collection is null) return;
        foreach (string sp in Members(collection.RootElement))
        {
            JsonDocument? doc = await GetAsync(http, sp, 6, true, failed, ct); if (doc is null) continue; JsonElement e = doc.RootElement;
            Add(r,d,host,model,tag,"RAID Controller",Str(e,"Name",Str(e,"Id",sp)),Health(e),State(e),Str(e,"Description"),Str(e,"PartNumber"),Str(e,"SerialNumber"),endpoint:sp);
            if (!deep && Health(e).Equals("OK",StringComparison.OrdinalIgnoreCase)) continue;
            if (e.TryGetProperty("StorageControllers", out JsonElement ctrls) && ctrls.ValueKind==JsonValueKind.Array)
                foreach (JsonElement c in ctrls.EnumerateArray())
                {
                    string controllerName = Str(c, "Name");
                    if (r.Rows.Any(x => x.Category.Equals("RAID Controller", StringComparison.OrdinalIgnoreCase) &&
                                        x.Component.Equals(controllerName, StringComparison.OrdinalIgnoreCase))) continue;
                    Add(r,d,host,model,tag,"RAID Controller",controllerName,Health(c),State(c),Str(c,"Model"),Str(c,"PartNumber"),Str(c,"SerialNumber"),endpoint:sp);
                }
            if (e.TryGetProperty("Drives", out JsonElement drives) && drives.ValueKind==JsonValueKind.Array)
                foreach (JsonElement dr in drives.EnumerateArray()) { string dp=Odata(dr); JsonDocument? dd=await GetAsync(http,dp,6,true,failed,ct); if(dd is null) continue; JsonElement x=dd.RootElement; string val=$"{Gb(x,"CapacityBytes")} GB; {Str(x,"MediaType")}; {Str(x,"Protocol")}; FailurePredicted={Str(x,"FailurePredicted")}"; Add(r,d,host,model,tag,"Physical Disk",Str(x,"Name",Str(x,"Id",dp)),Health(x),State(x),val,Str(x,"PartNumber"),Str(x,"SerialNumber"),endpoint:dp); }
            string vp=Link(e,"Volumes",sp+"/Volumes"); await CollectMembers(http,r,failed,d,host,model,tag,vp,"RAID / Virtual Disk",ct);
        }
    }

    private async Task CollectChassis(HttpClient http, ServerHardwareCollectionResult r, Dictionary<string,string> failed,
        DiscoveryItem d, string host, string model, string tag, string collectionPath, bool deep, CancellationToken ct)
    {
        using JsonDocument? col = await GetAsync(http, collectionPath, 6, true, failed, ct);
        if (col is null) return;
        foreach (string cp in Members(col.RootElement))
        {
            using JsonDocument? cd = await GetAsync(http, cp, 6, true, failed, ct);
            if (cd is null) continue;
            JsonElement ch = cd.RootElement;
            Add(r,d,host,model,tag,"Chassis",Str(ch,"Name",Str(ch,"Id",cp)),Health(ch),State(ch),Str(ch,"ChassisType"),Str(ch,"PartNumber"),Str(ch,"SerialNumber"),endpoint:cp);

            // Do not probe guessed Power/Thermal paths on enclosures: they are not system chassis.
            // Follow advertised links and support both legacy and Redfish 2022+ subsystem layout.
            bool physical = !Str(ch,"ChassisType").Equals("Enclosure", StringComparison.OrdinalIgnoreCase) &&
                !cp.Contains("/Enclosure.", StringComparison.OrdinalIgnoreCase);
            if (!physical) continue;

            int suppliesBefore = r.Rows.Count(x => x.Category == "Power Supply");
            int fansBefore = r.Rows.Count(x => x.Category == "Fan");
            int tempsBefore = r.Rows.Count(x => x.Category == "Temperature");

            // Legacy endpoints may be available on older iDRAC despite missing advertised links.
            if (HasLink(ch, "Power") || !HasLink(ch, "PowerSubsystem"))
            {
                string pp = Link(ch,"Power",cp+"/Power");
                using JsonDocument? power = await GetAsync(http,pp,6,true,failed,ct);
                if (power is not null && power.RootElement.TryGetProperty("PowerSupplies",out JsonElement supplies) && supplies.ValueKind==JsonValueKind.Array)
                    foreach (JsonElement p in supplies.EnumerateArray())
                        Add(r,d,host,model,tag,"Power Supply",Str(p,"Name",Str(p,"MemberId")),Health(p),State(p),
                            $"Capacity={Str(p,"PowerCapacityWatts")}W; Output={Str(p,"LastPowerOutputWatts")}W; Input={Str(p,"LineInputVoltage")}V",
                            Str(p,"PartNumber"),Str(p,"SerialNumber"),endpoint:pp);
            }
            if (HasLink(ch, "Thermal") || !HasLink(ch, "ThermalSubsystem"))
            {
                string tp = Link(ch,"Thermal",cp+"/Thermal");
                using JsonDocument? thermal = await GetAsync(http,tp,6,true,failed,ct);
                if (thermal is not null)
                {
                    if (thermal.RootElement.TryGetProperty("Fans",out JsonElement fans)&&fans.ValueKind==JsonValueKind.Array)
                        foreach(JsonElement f in fans.EnumerateArray())
                            Add(r,d,host,model,tag,"Fan",Str(f,"Name",Str(f,"MemberId")),Health(f),State(f),
                                $"ReadingRPM={Str(f,"ReadingRPM")}",Str(f,"PartNumber"),Str(f,"SerialNumber"),endpoint:tp);
                    if (thermal.RootElement.TryGetProperty("Temperatures",out JsonElement temps)&&temps.ValueKind==JsonValueKind.Array)
                        foreach(JsonElement te in temps.EnumerateArray())
                            Add(r,d,host,model,tag,"Temperature",Str(te,"Name",Str(te,"MemberId")),Health(te),State(te),
                                $"Reading={Str(te,"ReadingCelsius")}C; Critical={Str(te,"UpperThresholdCritical")}C; Fatal={Str(te,"UpperThresholdFatal")}C",endpoint:tp);
                }
            }

            if (r.Rows.Count(x => x.Category == "Power Supply") == suppliesBefore && HasLink(ch,"PowerSubsystem"))
            {
                string subPath = Link(ch,"PowerSubsystem","");
                using JsonDocument? sub = await GetAsync(http,subPath,6,true,failed,ct);
                if (sub is not null && HasLink(sub.RootElement,"PowerSupplies"))
                    await CollectModernMembers(http,r,failed,d,host,model,tag,Link(sub.RootElement,"PowerSupplies",""),"Power Supply",ct);
            }
            if (r.Rows.Count(x => x.Category == "Fan") == fansBefore && HasLink(ch,"ThermalSubsystem"))
            {
                string subPath = Link(ch,"ThermalSubsystem","");
                using JsonDocument? sub = await GetAsync(http,subPath,6,true,failed,ct);
                if (sub is not null && HasLink(sub.RootElement,"Fans"))
                    await CollectModernMembers(http,r,failed,d,host,model,tag,Link(sub.RootElement,"Fans",""),"Fan",ct);
            }
            // Sensors can expose temperatures when legacy Thermal is missing.
            // Avoid reading 30+ sensors on each 5-minute pass if temperature is already available.
            if (deep && r.Rows.Count(x => x.Category == "Temperature") == tempsBefore && HasLink(ch,"Sensors"))
                await CollectModernMembers(http,r,failed,d,host,model,tag,Link(ch,"Sensors",""),"Sensor",ct);
        }
    }

    private async Task CollectModernMembers(HttpClient http, ServerHardwareCollectionResult r,
        Dictionary<string,string> failed, DiscoveryItem d, string host, string model, string tag,
        string path, string category, CancellationToken ct)
    {
        using JsonDocument? col = await GetAsync(http,path,6,true,failed,ct);
        if (col is null) return;
        foreach (string memberPath in Members(col.RootElement))
        {
            using JsonDocument? item = await GetAsync(http,memberPath,6,true,failed,ct);
            if (item is null) continue;
            JsonElement e = item.RootElement;
            string name = Str(e,"Name",Str(e,"Id",memberPath));
            string kind = category;
            string value;
            if (category == "Fan")
                value = $"ReadingRPM={Str(e,"SpeedRPM",Str(e,"Reading"))}";
            else if (category == "Power Supply")
                value = $"Capacity={Str(e,"PowerCapacityWatts")}W; Output={Str(e,"LastPowerOutputWatts")}W";
            else
            {
                string readingType = Str(e,"ReadingType");
                kind = readingType.Equals("Temperature",StringComparison.OrdinalIgnoreCase) ? "Temperature" : "Sensor";
                value = $"Reading={Str(e,"Reading")}; Units={Str(e,"ReadingUnits")}";
            }
            if (r.Rows.Any(x => x.Category.Equals(kind,StringComparison.OrdinalIgnoreCase) &&
                                x.Component.Equals(name,StringComparison.OrdinalIgnoreCase))) continue;
            Add(r,d,host,model,tag,kind,name,Health(e),State(e),value,Str(e,"PartNumber"),Str(e,"SerialNumber"),endpoint:memberPath);
        }
    }

    private async Task CollectManagers(HttpClient http, ServerHardwareCollectionResult r, Dictionary<string,string> failed, DiscoveryItem d, string host, string model, string tag, string path, bool deep, CancellationToken ct)
    {
        JsonDocument? col=await GetAsync(http,path,6,true,failed,ct); if(col is null)return;
        foreach(string mp in Members(col.RootElement))
        {
            JsonDocument? md=await GetAsync(http,mp,6,true,failed,ct); if(md is null)continue; JsonElement m=md.RootElement;
            Add(r,d,host,model,tag,"Management Controller",Str(m,"Name"),Health(m),State(m),Str(m,"FirmwareVersion"),endpoint:mp);
            if(!deep) continue;
            // LogServices are historical events, not part of the authoritative component inventory.
            // Missing/unsupported LogServices must not invalidate an otherwise complete hardware snapshot.
            var eventFailures = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            string lp=Link(m,"LogServices",mp+"/LogServices"); JsonDocument? logs=await GetAsync(http,lp,6,true,eventFailures,ct); if(logs is null)continue;
            foreach(string service in Members(logs.RootElement))
            {
                JsonDocument? entries=await GetAsync(http,service+"/Entries",6,true,eventFailures,ct); if(entries is null)continue;
                foreach (JsonElement member in MemberElements(entries.RootElement))
                {
                    using JsonDocument? entry = string.IsNullOrWhiteSpace(Str(member, "Created")) && !string.IsNullOrWhiteSpace(Odata(member))
                        ? await GetAsync(http, Odata(member), 6, true, eventFailures, ct) : null;
                    if (entry is null && string.IsNullOrWhiteSpace(Str(member, "Created"))) continue;
                    JsonElement item = entry?.RootElement ?? member;
                    string created = Str(item, "Created");
                    if (!DateTimeOffset.TryParse(created, System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.AssumeUniversal, out var timestamp) ||
                        timestamp < DateTimeOffset.UtcNow.AddDays(-30)) continue;
                    string message = Str(item, "Message");
                    string severity = NormalizeHardwareEventSeverity(Str(item, "Severity"), message);
                    if (string.IsNullOrEmpty(severity)) continue;

                    string source = Link(item, "OriginOfCondition", service);
                    string occurrence = Odata(item);
                    if (string.IsNullOrWhiteSpace(occurrence) && !string.IsNullOrWhiteSpace(Str(item, "Id")))
                        occurrence = service + "/Entries/" + Str(item, "Id");
                    Add(r, d, host, model, tag, "Hardware Event", Str(item, "Name"), severity,
                        timestamp.ToUniversalTime().ToString("O"), "", message: message, endpoint: service + "/Entries");
                    var row = r.Rows[^1];
                    row.EventTypeId = Str(item, "MessageId", Str(item, "Name"));
                    row.EventOccurrenceId = occurrence;
                    row.EventSource = source;
                }
            }
            if (eventFailures.Count > 0)
                _logger.LogWarning("Redfish event history partially unavailable for {IP} manager {Manager}: {Count} endpoint(s). Component snapshot unaffected.",
                    d.IPAddress, mp, eventFailures.Count);
        }
    }

    private async Task CollectMembers(HttpClient http, ServerHardwareCollectionResult r, Dictionary<string,string> failed, DiscoveryItem d, string host, string model, string tag, string path, string category, CancellationToken ct)
    {
        JsonDocument? col=await GetAsync(http,path,6,true,failed,ct); if(col is null)return;
        foreach(string p in Members(col.RootElement)) { JsonDocument? md=await GetAsync(http,p,6,true,failed,ct); if(md is null)continue; JsonElement e=md.RootElement; string name=Str(e,"DeviceLocator",Str(e,"Name",Str(e,"Id",p))); string value=Str(e,"Model"); if(e.TryGetProperty("CapacityMiB",out JsonElement cap)&&cap.TryGetDouble(out double mib)) value=$"{mib/1024:0.0} GB; {value}"; Add(r,d,host,model,tag,category,name,Health(e),State(e),value,Str(e,"PartNumber"),Str(e,"SerialNumber"),endpoint:p); }
    }

    private async Task<JsonDocument?> GetAsync(HttpClient http, string path, int timeoutSeconds, bool optional,
        Dictionary<string, string> failed, CancellationToken token)
    {
        JsonDocument? first = await ReadResourceAsync(http, path, timeoutSeconds, optional, failed, token);
        if (first is null) return null;

        string next = Str(first.RootElement, "Members@odata.nextLink");
        if (string.IsNullOrWhiteSpace(next)) return first;

        using (first)
        {
            var members = MemberElements(first.RootElement).Select(member => member.Clone()).ToList();
            Uri current = new(http.BaseAddress!, path);
            var visited = new HashSet<string>(StringComparer.Ordinal) { current.AbsoluteUri };
            while (!string.IsNullOrWhiteSpace(next))
            {
                token.ThrowIfCancellationRequested();
                if (!Uri.TryCreate(current, next, out Uri? pageUri) || !visited.Add(pageUri.AbsoluteUri) || visited.Count > 1000)
                {
                    failed[path] = "Invalid Redfish continuation";
                    break;
                }

                using JsonDocument? page = await ReadResourceAsync(http, pageUri.AbsoluteUri, timeoutSeconds, true, failed, token);
                if (page is null || page.RootElement.ValueKind != JsonValueKind.Object ||
                    !page.RootElement.TryGetProperty("Members", out var pageMembers) ||
                    pageMembers.ValueKind != JsonValueKind.Array)
                {
                    failed[path] = "Incomplete Redfish collection";
                    break;
                }
                members.AddRange(pageMembers.EnumerateArray().Select(member => member.Clone()));
                current = pageUri;
                next = Str(page.RootElement, "Members@odata.nextLink");
            }

            var collection = first.RootElement.EnumerateObject()
                .Where(property => property.Name is not "Members" and not "Members@odata.nextLink")
                .ToDictionary(property => property.Name, property => (object)property.Value.Clone());
            collection["Members"] = members;
            return JsonSerializer.SerializeToDocument(collection);
        }
    }

    private async Task<JsonDocument?> ReadResourceAsync(HttpClient http,string path,int timeoutSeconds,bool optional,Dictionary<string,string> failed,CancellationToken outer)
    {
        if (!Uri.TryCreate(http.BaseAddress, path, out Uri? resource) || resource.Scheme != Uri.UriSchemeHttps ||
            !resource.Host.Equals(http.BaseAddress!.Host, StringComparison.OrdinalIgnoreCase) ||
            resource.Port != http.BaseAddress.Port || !string.IsNullOrEmpty(resource.UserInfo))
        {
            failed[path] = "Invalid Redfish resource URI";
            return null;
        }
        using var cts=CancellationTokenSource.CreateLinkedTokenSource(outer); cts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
        try { using HttpResponseMessage response=await http.GetAsync(resource,cts.Token); if(!response.IsSuccessStatusCode){if(optional)failed[path]=$"HTTP {(int)response.StatusCode}"; return null;} string body=await response.Content.ReadAsStringAsync(cts.Token); return JsonDocument.Parse(body); }
        catch(OperationCanceledException) when(!outer.IsCancellationRequested){if(optional)failed[path]="Timeout"; return null;}
        catch(Exception ex) when(!outer.IsCancellationRequested){if(optional)failed[path]=ex.GetType().Name; return null;}
    }

    private static void Add(ServerHardwareCollectionResult r,DiscoveryItem d,string host,string model,string tag,string category,string component,string health,string state,string value,string part="",string serial="",string message="",string endpoint="") => r.Rows.Add(new ServerHardwareRow{DeviceId=d.DeviceId,IPAddress=d.IPAddress,Vendor=d.Vendor,HostName=host,Model=model,ServiceTag=tag,Category=category,Component=component,Health=health,State=state,Value=value,PartNumber=part,SerialNumber=serial,Message=message,Endpoint=endpoint});
    private static string Str(JsonElement e,string name,string fallback="") => e.ValueKind==JsonValueKind.Object && e.TryGetProperty(name,out JsonElement v) && v.ValueKind!=JsonValueKind.Null ? v.ToString() : fallback;
    private static string Health(JsonElement e)=>e.ValueKind==JsonValueKind.Object&&e.TryGetProperty("Status",out JsonElement s)?Str(s,"Health"):"";
    private static string State(JsonElement e)=>e.ValueKind==JsonValueKind.Object&&e.TryGetProperty("Status",out JsonElement s)?Str(s,"State"):"";
    private static string Link(JsonElement e,string name,string fallback){if(e.ValueKind==JsonValueKind.Object&&e.TryGetProperty(name,out JsonElement x)){string p=Odata(x);if(!string.IsNullOrWhiteSpace(p))return p;}return fallback;}
    private static bool HasLink(JsonElement e, string name) => e.ValueKind == JsonValueKind.Object &&
        e.TryGetProperty(name, out JsonElement link) && !string.IsNullOrWhiteSpace(Odata(link));
    private static string Odata(JsonElement e)=>e.ValueKind==JsonValueKind.Object&&e.TryGetProperty("@odata.id",out JsonElement x)?x.ToString():"";
    private static string FirstMember(JsonElement e)=>Members(e).FirstOrDefault()??"";
    private static IEnumerable<string> Members(JsonElement e)=>MemberElements(e).Select(Odata).Where(x=>!string.IsNullOrWhiteSpace(x));
    private static IEnumerable<JsonElement> MemberElements(JsonElement e)
    {
        if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty("Members", out JsonElement m) || m.ValueKind != JsonValueKind.Array)
            return Enumerable.Empty<JsonElement>();
        return m.EnumerateArray().ToArray();
    }
    private static string Gb(JsonElement e,string name)=>e.TryGetProperty(name,out JsonElement x)&&x.TryGetDouble(out double b)?(b/1024/1024/1024).ToString("0.0"):"";
    private static bool IsLegacy(string model)=>System.Text.RegularExpressions.Regex.IsMatch(model??"",@"R\d(10|20)",System.Text.RegularExpressions.RegexOptions.IgnoreCase);
    private static string CategoryFor(string p)=>p.Contains("Log",StringComparison.OrdinalIgnoreCase)||p.Contains("Entries",StringComparison.OrdinalIgnoreCase)?"Hardware Logs":p.Contains("Thermal",StringComparison.OrdinalIgnoreCase)?"Thermal":p.Contains("Power",StringComparison.OrdinalIgnoreCase)?"Power":p.Contains("Storage",StringComparison.OrdinalIgnoreCase)||p.Contains("Drive",StringComparison.OrdinalIgnoreCase)||p.Contains("Volume",StringComparison.OrdinalIgnoreCase)?"Storage":p.Contains("Memory",StringComparison.OrdinalIgnoreCase)?"Memory":p.Contains("Processor",StringComparison.OrdinalIgnoreCase)?"CPU":p.Contains("Network",StringComparison.OrdinalIgnoreCase)||p.Contains("Ethernet",StringComparison.OrdinalIgnoreCase)?"NIC":"Collection";
    private static string NormalizeHardwareEventSeverity(string severity, string message)
    {
        string source = $"{severity} {message}";
        if (ContainsAny(source, "critical", "fatal", "panic", "emergency", "alert")) return "Critical";
        if (ContainsAny(source, "error", "failed", "failure", "fault")) return "Error";
        if (ContainsAny(source, "warning", "warn", "degraded", "degrade", "caution")) return "Warning";
        return string.Empty; // OK/Normal/Informational/Unknown are not event records for Central.
    }
    private static bool ContainsAny(string value, params string[] terms) =>
        terms.Any(term => value.Contains(term, StringComparison.OrdinalIgnoreCase));

}
