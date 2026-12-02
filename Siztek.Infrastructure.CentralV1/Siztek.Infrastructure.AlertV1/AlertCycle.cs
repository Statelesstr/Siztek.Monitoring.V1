using System.Security.Cryptography;
using System.Text;

namespace Siztek.Infrastructure.AlertV1;

// Snapshot engine: one message per site, only when that site's last Graph-accepted
// state changes. Does not write any SQL tables and never treats missing telemetry as OK.
public sealed class AlertCycle(AlertRepository repository, ILogger<AlertCycle> log)
{
    private static string Fingerprint(IEnumerable<Alert> items,IEnumerable<ReviewHost> reviews)
    {
        // Stable semantic states: ignore changing percentages, elapsed minutes,
        // timestamps and descriptive prose. But preserve fresh/stale transitions.
        var entries=items.Select(a=>"A|"+a.Key+"|"+a.Severity+"|"+a.Category+"|"+
            (a.Message.Contains("LAST KNOWN",StringComparison.OrdinalIgnoreCase)?"STALE":"CURRENT"));
        var findings=reviews.SelectMany(r=>r.Findings.Select(f=>"H|"+r.HostKey+"|"+f.Component+"|"+f.Severity));
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join("\n",entries.Concat(findings).OrderBy(x=>x,StringComparer.Ordinal)))));
    }

    private static DateTime TurkeyNow(DateTime utc)
    {
        // Windows uses Turkey Standard Time; Linux uses Europe/Istanbul.
        try { return TimeZoneInfo.ConvertTimeFromUtc(utc,TimeZoneInfo.FindSystemTimeZoneById("Turkey Standard Time")); }
        catch(TimeZoneNotFoundException) { return TimeZoneInfo.ConvertTimeFromUtc(utc,TimeZoneInfo.FindSystemTimeZoneById("Europe/Istanbul")); }
    }

    private static bool HasQueuedSite(AlertOptions cfg,string site)
    {
        // A prior Pending, in-flight, Failed or Uncertain delivery must be resolved
        // before queueing another snapshot for the same site.
        foreach(var stage in new[]{"Pending","Processing","Failed","Uncertain"})
            foreach(var file in Directory.GetFiles(FileState.Queue(cfg,stage),"*.json"))
            {
                var queued=FileState.Read<AlertBundle>(file);
                if(string.IsNullOrWhiteSpace(queued.Site))
                    throw new InvalidDataException("Legacy unscoped queued item requires manual isolation: "+file);
                if(string.Equals(queued.Site,site,StringComparison.Ordinal)) return true;
            }
        return false;
    }

    public async Task RunAsync(AlertOptions cfg,CancellationToken ct)
    {
        var snap=await repository.ReadAsync(cfg,ct); // Entire SQL snapshot must succeed.
        var path=FileState.StatePath(cfg);
        bool first=!File.Exists(path);
        if(first&&!cfg.AutoBaselineIfMissing)
            throw new InvalidOperationException("V1.3 state absent; initial baseline not authorized.");
        var state=first?new AlertState {SchemaVersion=13,InitializedUtc=DateTime.UtcNow}:FileState.Load(cfg);
        if(state.SchemaVersion!=13) throw new InvalidDataException("V1.3 state schema mismatch; no automatic migration");
        var now=DateTime.UtcNow;
        var current=snap.Alerts.ToDictionary(a=>a.Key,a=>a,StringComparer.Ordinal);

        // Retain all previously reported issues until positive healthy evidence exists.
        // A Collector failure must never falsely clear child alarms.
        foreach(var prior in state.Sites.Values.SelectMany(s=>s.Items))
            if(!current.ContainsKey(prior.Key) && !snap.ConfirmedHealthy.ContainsKey(prior.Key))
                current[prior.Key]=prior with { Message=prior.Message.Contains("LAST KNOWN",StringComparison.OrdinalIgnoreCase)
                    ?prior.Message:prior.Message+" [LAST KNOWN - no current confirming measurement]" };

        // Preserve previously reported VM power transitions, but don't declare
        // all existing powered-off VMs as failures on initial boot.
        foreach(var vm in snap.Vms.Values)
        {
            var previous=state.Vms.GetValueOrDefault(vm.Id);
            bool hostWasStale=state.HostGates.TryGetValue(vm.HostId,out var gate)&&gate!="FRESH";
            bool comparable=!first&&!hostWasStale&&previous is not null&&previous.ESXiHostId==vm.HostId&&previous.SeenUtc<vm.SeenUtc;
            string key="VM:"+vm.Id+":POWER";
            if(comparable && previous!.Power=="ON"&&vm.Power=="OFF")
                current[key]=new Alert(key,"CRITICAL","VM_POWER",vm.Customer,vm.Name,vm.Endpoint,
                    $"VM transitioned ON -> OFF on {vm.HostName}; planned shutdown NOT established.",vm.SeenUtc);
            else if(comparable && previous!.Power=="OFF"&&vm.Power=="ON")
                snap.ConfirmedHealthy[key]="Fresh observation confirms VM powered ON";
            if(previous==null||previous.SeenUtc<=vm.SeenUtc)
                state.Vms[vm.Id]=new VmState {Power=vm.Power,ESXiHostId=vm.HostId,SeenUtc=vm.SeenUtc};
        }
        foreach(var (host,gate) in snap.HostGates)state.HostGates[host]=gate;

        // Carry unresolved VM issue only when it has not been positively recovered.
        foreach(var prior in state.Sites.Values.SelectMany(s=>s.Items))
            if(prior.Category=="VM_POWER"&&!current.ContainsKey(prior.Key)&&!snap.ConfirmedHealthy.ContainsKey(prior.Key))
                current[prior.Key]=prior;

        // Historical hardware review is only a last-known observation, never a
        // confirmed active fault. Preserve existing reviewed findings until there
        // is trustworthy resolution evidence; avoid event-log based alerts.
        var reviews=snap.Reviews.Values.ToDictionary(x=>x.HostKey,x=>x,StringComparer.Ordinal);
        foreach(var old in state.Sites.Values.SelectMany(s=>s.Reviews))
            reviews.TryAdd(old.HostKey,old); // Cannot erase historical finding without per-component OK evidence.
        foreach(var key in reviews.Keys)
            if(current.TryGetValue(key,out var existing)&&existing.Category=="HARDWARE")current.Remove(key);

        // Include sites that were previously notified, enabling ALL CLEAR after
        // positively verified last-issue recovery.
        var sites=current.Values.Select(a=>a.Customer)
            .Concat(reviews.Values.Select(r=>r.Customer))
            .Concat(state.Sites.Keys)
            .Concat(snap.Customers)
            .Distinct(StringComparer.Ordinal)
            .OrderBy(s=>s,StringComparer.Ordinal)
            .ToList();
        int queuedCount=0;
        var turkeyNow=TurkeyNow(now);
        var turkeyDate=turkeyNow.ToString("yyyy-MM-dd",System.Globalization.CultureInfo.InvariantCulture);
        foreach(var site in sites)
        {
            ct.ThrowIfCancellationRequested();
            if(string.IsNullOrWhiteSpace(site)) throw new InvalidDataException("Site/customer name is empty");
            var items=current.Values.Where(a=>a.Customer==site)
                .OrderByDescending(a=>a.Severity=="CRITICAL").ThenBy(a=>a.Key,StringComparer.Ordinal).ToList();
            var siteReviews=reviews.Values.Where(r=>r.Customer==site)
                .OrderBy(r=>r.HostKey,StringComparer.Ordinal).ToList();
            string fingerprint=Fingerprint(items,siteReviews);
            bool accepted=state.Sites.TryGetValue(site,out var last);
            bool changed=!accepted || last!.Fingerprint!=fingerprint;
            // Once every Turkey-local calendar day, send the current customer snapshot,
            // including an empty ALL CLEAR. Daily delivery is independent of changes.
            // If a change is also due, send it first, then the daily snapshot on
            // the next cycle after Graph accepts the change notification.
            // Sites with no prior baseline and no alerts will not be discovered by
            // this snapshot; pre-existing customer baselines remain eligible.
            bool dailyDue=accepted && cfg.DailyDigestEnabled && cfg.DailyDigestHourTurkey>=0 &&
                cfg.DailyDigestHourTurkey<=23 && turkeyNow.Hour>=cfg.DailyDigestHourTurkey &&
                !string.Equals(last!.LastDailyDigestTurkeyDate,turkeyDate,StringComparison.Ordinal);
            // Every known customer participates, including those with zero current alarms.
            if(!changed && !dailyDue)continue;
            if(HasQueuedSite(cfg,site))
            {
                log.LogWarning("Site {Site} changed but has a pending/unresolved mail; deferred",site);
                continue;
            }
            var recovered=new List<Alert>();
            if(accepted)
            {
                var currentKeys=items.Select(x=>x.Key).ToHashSet(StringComparer.Ordinal);
                recovered=last!.Items.Where(x=>!currentKeys.Contains(x.Key)&&snap.ConfirmedHealthy.ContainsKey(x.Key))
                    .Select(x=>new Alert(x.Key,"RECOVERED",x.Category,x.Customer,x.Host,x.IP,snap.ConfirmedHealthy[x.Key],now)).ToList();
            }
            var bundle=new AlertBundle {Site=site,Fingerprint=fingerprint,Items=items,Reviews=siteReviews,
                Recoveries=changed?recovered:[],CreatedUtc=now,
                Kind=changed?"Change":"DailyDigest",
                DailyDigestTurkeyDate=changed?"":turkeyDate};
            FileState.Enqueue(cfg,bundle);
            queuedCount++;
            log.LogWarning("Queued site {Site} {Kind}: {Alerts} alarms, {Reviews} reviews, {Id}",site,bundle.Kind,items.Count,siteReviews.Count,bundle.Id);
        }
        FileState.Write(path,state); // VM observation only; accepted snapshots never advanced here.
        log.LogInformation("V1.3 snapshot complete; {Sites} sites, {Queued} site messages queued",sites.Count,queuedCount);
    }
}
