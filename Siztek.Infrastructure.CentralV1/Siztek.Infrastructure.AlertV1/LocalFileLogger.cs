using Microsoft.Extensions.Logging;

namespace Siztek.Infrastructure.AlertV1;

public sealed class LocalFileLoggerProvider(string root) : ILoggerProvider
{
    private readonly object _sync=new();
    public ILogger CreateLogger(string categoryName)=>new LocalFileLogger(root,categoryName,_sync);
    public void Dispose() { }
}
internal sealed class LocalFileLogger(string root,string category,object sync):ILogger
{
    public IDisposable BeginScope<TState>(TState state) where TState:notnull => EmptyScope.Instance;
    public bool IsEnabled(LogLevel level)=>level>=LogLevel.Information;
    public void Log<TState>(LogLevel level,EventId eventId,TState state,Exception? exception,Func<TState,Exception?,string> formatter)
    {
        if(!IsEnabled(level))return;
        string message=$"{DateTime.UtcNow:O} [{level}] {category}: {formatter(state,exception)}";
        if(exception!=null) message+=" | "+exception;
        lock(sync)
        {
            string folder=Path.Combine(root,"Logs");
            Directory.CreateDirectory(folder);
            File.AppendAllText(Path.Combine(folder,$"siztek-alert-{DateTime.UtcNow:yyyyMMdd}.log"),message+Environment.NewLine);
        }
    }
    private sealed class EmptyScope:IDisposable { public static readonly EmptyScope Instance=new();public void Dispose() { } }
}
