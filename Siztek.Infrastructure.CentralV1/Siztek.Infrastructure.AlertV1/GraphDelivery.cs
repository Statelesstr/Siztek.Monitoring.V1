using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace Siztek.Infrastructure.AlertV1;

public sealed class GraphDelivery(IHttpClientFactory httpFactory,ILogger<GraphDelivery> log)
{
    private static string Base64Url(byte[] bytes)=>Convert.ToBase64String(bytes).TrimEnd('=').Replace('+','-').Replace('/','_');
    private static string JsonPart(object value)=>Base64Url(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(value)));
    private static X509Certificate2 Certificate(string thumbprint)
    {
        using var store=new X509Store(StoreName.My,StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly);
        // The configured thumbprint pins the exact application-authentication certificate.
        // Find(..., validOnly:true) also enforces OS chain trust and rejects self-signed
        // application certificates even when they are registered with Entra ID.
        // We deliberately separate lookup from key/time checks; no arbitrary certs are accepted.
        string normalizedThumbprint = new string((thumbprint ?? string.Empty)
            .Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
        if (normalizedThumbprint.Length != 40 ||
            !string.Equals(normalizedThumbprint, thumbprint?.Trim().Replace(" ", ""), StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Graph certificate thumbprint is missing or malformed.");
        var cert = store.Certificates.Find(X509FindType.FindByThumbprint, normalizedThumbprint, validOnly:false)
            .OfType<X509Certificate2>().FirstOrDefault();
        if (cert is null)
            throw new InvalidOperationException("Configured Graph certificate not found in LocalMachine/My.");
        var now = DateTime.UtcNow;
        if (now < cert.NotBefore.ToUniversalTime() || now > cert.NotAfter.ToUniversalTime())
            throw new InvalidOperationException("Configured Graph certificate is not within its validity dates.");
        if (!cert.HasPrivateKey)
            throw new InvalidOperationException("Configured Graph certificate has no private key.");
        // GetRSAPrivateKey() in ClientAssertion verifies actual key access under the
        // process identity; Graph/Entra validates the resulting assertion signature.
        return cert;
    }
    private static string ClientAssertion(GraphOptions graph)
    {
        using var cert=Certificate(graph.CertificateThumbprint);
        using var rsa=cert.GetRSAPrivateKey()??throw new InvalidOperationException("Configured Graph certificate has no accessible RSA private key for this account.");
        var audience=$"https://login.microsoftonline.com/{graph.TenantId}/oauth2/v2.0/token";
        var header=JsonPart(new Dictionary<string,object> { ["alg"]="RS256",["typ"]="JWT",["x5t"]=Base64Url(cert.GetCertHash()) });
        var utc=DateTimeOffset.UtcNow;
        var payload=JsonPart(new Dictionary<string,object> {
            ["aud"]=audience,["iss"]=graph.ClientId,["sub"]=graph.ClientId,
            ["jti"]=Guid.NewGuid().ToString(),["nbf"]=utc.ToUnixTimeSeconds()-30,
            ["exp"]=utc.AddMinutes(5).ToUnixTimeSeconds() });
        string value=header+"."+payload;
        string signature=Base64Url(rsa.SignData(Encoding.ASCII.GetBytes(value),HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1));
        return value+"."+signature;
    }
    private async Task<string> AccessTokenAsync(GraphOptions cfg,CancellationToken ct)
    {
        var endpoint=$"https://login.microsoftonline.com/{cfg.TenantId}/oauth2/v2.0/token";
        using var request=new HttpRequestMessage(HttpMethod.Post,endpoint) {
            Content=new FormUrlEncodedContent(new Dictionary<string,string> {
                ["client_id"]=cfg.ClientId,["scope"]="https://graph.microsoft.com/.default",
                ["grant_type"]="client_credentials",
                ["client_assertion_type"]="urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ["client_assertion"]=ClientAssertion(cfg)
            })
        };
        using var response=await httpFactory.CreateClient().SendAsync(request,ct);
        string content=await response.Content.ReadAsStringAsync(ct);
        if(!response.IsSuccessStatusCode)
            throw new InvalidOperationException($"OAuth token HTTP {(int)response.StatusCode}; verify certificate and app configuration. (Details withheld from logs)");
        using var doc=JsonDocument.Parse(content);
        return doc.RootElement.GetProperty("access_token").GetString()??throw new InvalidDataException("No access token");
    }
    private async Task<HttpStatusCode> SendAsync(AlertOptions cfg,AlertBundle bundle,CancellationToken ct)
    {
        string token=await AccessTokenAsync(cfg.Graph,ct);
        object recipient(string email)=>new {emailAddress=new {address=email}};
        var message=new {
            message=new {
                subject=string.IsNullOrWhiteSpace(bundle.Site)?"[SIZTEK ALERT] Graph Test":
                    (bundle.Kind=="DailyDigest"?bundle.Site+" - Daily Alarm Summary":bundle.Site+" Alarms"),
                body=new {contentType="HTML",content=HtmlReport.Render(bundle)},
                toRecipients=cfg.Graph.To.Select(recipient).ToArray(),
                ccRecipients=cfg.Graph.Cc.Select(recipient).ToArray()
            },saveToSentItems=true
        };
        var url=$"https://graph.microsoft.com/v1.0/users/{Uri.EscapeDataString(cfg.Graph.Sender)}/sendMail";
        using var request=new HttpRequestMessage(HttpMethod.Post,url);
        request.Headers.Authorization=new AuthenticationHeaderValue("Bearer",token);
        request.Content=new StringContent(JsonSerializer.Serialize(message),Encoding.UTF8,"application/json");
        using var response=await httpFactory.CreateClient().SendAsync(request,ct);
        if(response.StatusCode!=HttpStatusCode.Accepted)
        {
            string detail=await response.Content.ReadAsStringAsync(ct);
            throw new GraphStatusException(response.StatusCode,"Graph sendMail rejected request: HTTP "+(int)response.StatusCode);
        }
        return response.StatusCode;
    }
    // Explicit one-off connectivity test. No SQL reads, no state/queue writes, and no production recipients.
    // Use only via the foreground --test-email command; HTTP 202 is acceptance, not inbox delivery.
    public async Task SendTestAsync(AlertOptions cfg, string testRecipient, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(testRecipient) ||
            testRecipient.Contains('\r') || testRecipient.Contains('\n') ||
            !System.Net.Mail.MailAddress.TryCreate(testRecipient, out var address) ||
            !string.Equals(address.Address,testRecipient,StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Provide one valid test recipient address.",nameof(testRecipient));
        if (string.IsNullOrWhiteSpace(cfg.Graph.Sender))
            throw new InvalidOperationException("Graph sender is not configured.");
        var testCfg = new AlertOptions
        {
            Graph = new GraphOptions
            {
                TenantId=cfg.Graph.TenantId,
                ClientId=cfg.Graph.ClientId,
                CertificateThumbprint=cfg.Graph.CertificateThumbprint,
                Sender=cfg.Graph.Sender,
                To=[testRecipient],
                Cc=[]
            }
        };
        var now=DateTime.UtcNow;
        var testBundle=new AlertBundle
        {
            Items=[new Alert("TEST:GRAPH:"+Guid.NewGuid().ToString("N"),"INFO","GRAPH_TEST",
                "SiztekAlert TEST","Notification connectivity test","",
                "This is an explicitly requested TEST message. No actual monitoring alarm is implied.",now)],
            CreatedUtc=now
        };
        await SendAsync(testCfg,testBundle,ct);
        log.LogInformation("Graph accepted one-off TEST message; recipient inbox delivery not confirmed.");
    }

    private static void CommitAccepted(AlertOptions cfg,AlertBundle bundle)
    {
        if(string.IsNullOrWhiteSpace(bundle.Site))
            throw new InvalidDataException("Unscoped legacy queue entry blocked; site cannot be committed.");
        var state=FileState.Load(cfg);
        if(state.SchemaVersion!=13) throw new InvalidDataException("V1.3 state schema mismatch");
        // Daily summaries must not overwrite a more recent change snapshot.
        // A retry or service restart also must not reset the daily dedup date.
        state.Sites.TryGetValue(bundle.Site,out var previous);
        if(bundle.Kind=="DailyDigest")
        {
            if(previous is null)
                throw new InvalidDataException("Daily digest cannot commit before an accepted site baseline.");
            if(string.IsNullOrWhiteSpace(bundle.DailyDigestTurkeyDate))
                throw new InvalidDataException("Daily digest date missing.");
            previous.LastDailyDigestTurkeyDate=bundle.DailyDigestTurkeyDate;
        }
        else
        {
            state.Sites[bundle.Site]=new SiteDeliveryState
            {
                Fingerprint=bundle.Fingerprint,
                AcceptedUtc=bundle.GraphAcceptedUtc??DateTime.UtcNow,
                // Change notifications never satisfy or postpone the daily report.
                LastDailyDigestTurkeyDate=previous?.LastDailyDigestTurkeyDate??"",
                Items=bundle.Items,
                Reviews=bundle.Reviews
            };
        }
        FileState.Write(FileState.StatePath(cfg),state);
    }

    public async Task DeliverPendingAsync(AlertOptions cfg,CancellationToken ct)
    {
        // Process old Processing items conservatively: request outcome is unknown after a crash.
        foreach(var orphan in Directory.GetFiles(FileState.Queue(cfg,"Processing"),"*.json"))
        {
            string uncertain=Path.Combine(FileState.Queue(cfg,"Uncertain"),Path.GetFileName(orphan));
            var prior=FileState.Read<AlertBundle>(orphan);
            if(prior.GraphAccepted && !string.IsNullOrWhiteSpace(prior.Site))
            {
                CommitAccepted(cfg,prior);
                File.Move(orphan,Path.Combine(FileState.Queue(cfg,"Sent"),Path.GetFileName(orphan)),true);
                continue;
            }
            File.Move(orphan,uncertain,true);
            log.LogError("Previous in-flight Graph message outcome unknown; moved to Uncertain: {Name}",Path.GetFileName(orphan));
        }
        foreach(var path in Directory.GetFiles(FileState.Queue(cfg,"Pending"),"*.json").OrderBy(x=>x))
        {
            ct.ThrowIfCancellationRequested();
            AlertBundle bundle;
            try {bundle=FileState.Read<AlertBundle>(path);}
            catch(Exception ex) { log.LogError(ex,"Cannot read queued message {Path}",path);continue; }
            if(string.IsNullOrWhiteSpace(bundle.Site) || string.IsNullOrWhiteSpace(bundle.Fingerprint))
            {
                log.LogError("Unscoped or legacy queued message {Id}; BLOCKED, never auto-send",bundle.Id);
                continue;
            }
            if(bundle.LastAttemptUtc.HasValue && (DateTime.UtcNow-bundle.LastAttemptUtc.Value).TotalMinutes<Math.Min(60,Math.Pow(2,Math.Min(6,bundle.Attempts))))continue;
            var inFlight=Path.Combine(FileState.Queue(cfg,"Processing"),Path.GetFileName(path));
            File.Move(path,inFlight);
            bundle.Attempts++;
            bundle.LastAttemptUtc=DateTime.UtcNow;
            FileState.Write(inFlight,bundle);
            try
            {
                await SendAsync(cfg,bundle,ct);
                bundle.GraphAccepted=true;
                bundle.GraphAcceptedUtc=DateTime.UtcNow;
                bundle.LastError=null;
                FileState.Write(inFlight,bundle);
                // Commit the last-notified snapshot only after explicit Graph HTTP 202.
                // If the process dies here, Processing with GraphAccepted=true is
                // reconciled on next run without sending a duplicate email.
                CommitAccepted(cfg,bundle);
                File.Move(inFlight,Path.Combine(FileState.Queue(cfg,"Sent"),Path.GetFileName(path)));
                log.LogInformation("Graph accepted site snapshot {Site}/{Id}; inbox delivery not confirmed",bundle.Site,bundle.Id);
            }
            catch(GraphStatusException ex)
            {
                bundle.LastError=ex.Message;
                FileState.Write(inFlight,bundle);
                string stage=ex.Status==HttpStatusCode.TooManyRequests ? "Pending"
                    : ex.Status is HttpStatusCode.ServiceUnavailable or HttpStatusCode.BadGateway or HttpStatusCode.GatewayTimeout or HttpStatusCode.InternalServerError ? "Uncertain" : "Failed";
                // 429 is an explicit rejection and can be retried with backoff; 5xx may be ambiguous.
                File.Move(inFlight,Path.Combine(FileState.Queue(cfg,stage),Path.GetFileName(path)));
                log.LogError(ex,"Graph returned HTTP status; message moved to {Stage}",stage);
            }
            catch(Exception ex)
            {
                bundle.LastError=ex.GetType().Name+": "+ex.Message;
                FileState.Write(inFlight,bundle);
                // Request may have reached Graph before timeout, cancellation or networking exception.
                File.Move(inFlight,Path.Combine(FileState.Queue(cfg,"Uncertain"),Path.GetFileName(path)));
                log.LogError(ex,"Graph delivery outcome UNCERTAIN; operator must reconcile before retry.");
            }
        }
    }
    private sealed class GraphStatusException(HttpStatusCode status,string message):Exception(message)
    {
        public HttpStatusCode Status { get; }=status;
    }
}
