using Microsoft.Extensions.Options;

namespace Siztek.Infrastructure.AlertV1;

public sealed class Worker(ILogger<Worker> log, IOptionsMonitor<AlertOptions> options, AlertCycle cycle, GraphDelivery delivery) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        log.LogInformation("SiztekAlertService started; default mode is SAFE until flags explicitly enabled.");
        while (!ct.IsCancellationRequested)
        {
            var cfg=options.CurrentValue;
            try
            {
                FileState.Ensure(cfg);
                if(cfg.EngineEnabled) await cycle.RunAsync(cfg,ct);
                if(cfg.DeliveryEnabled) await delivery.DeliverPendingAsync(cfg,ct);
                if(!cfg.EngineEnabled && !cfg.DeliveryEnabled)
                    log.LogInformation("SAFE MODE: engine and delivery are disabled.");
            }
            catch(OperationCanceledException) when(ct.IsCancellationRequested) { break; }
            catch(Exception e) { log.LogError(e,"Monitoring cycle failed. Fail closed; no automatic state reset."); }
            try { await Task.Delay(TimeSpan.FromMinutes(Math.Max(1,cfg.IntervalMinutes)),ct); }
            catch(OperationCanceledException) { break; }
        }
    }
}
