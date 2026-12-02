using System.Management;

namespace Siztek.Infrastructure.Collector.Monitoring;

public sealed class WindowsConnection
{
    public ManagementScope CreateConnectedScope(string target, string? username = null, string? password = null)
    {
        var options = new ConnectionOptions
        {
            Impersonation = ImpersonationLevel.Impersonate,
            EnablePrivileges = true,
            Timeout = TimeSpan.FromSeconds(60)
        };

        if (!string.IsNullOrWhiteSpace(username))
        {
            options.Username = username;
            options.Password = password ?? "";
        }

        var scope = new ManagementScope($@"\\{target}\root\cimv2", options);
        scope.Connect();
        return scope;
    }

    public bool CanConnect(string target, out string? error)
    {
        try
        {
            _ = CreateConnectedScope(target);
            error = null;
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }
}
