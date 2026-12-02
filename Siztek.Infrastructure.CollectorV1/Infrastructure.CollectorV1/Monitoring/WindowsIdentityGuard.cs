using System;
using System.IO;
using Siztek.Infrastructure.Collector.Models;

namespace Siztek.Infrastructure.Collector.Monitoring;

// Identity validation for every Windows Server, not Exchange/DAG-specific.
// IPs and DNS aliases are endpoints, never authoritative machine identities.
public static class WindowsIdentityGuard
{
    private static string Normalize(string? name) =>
        (name ?? string.Empty).Trim().TrimEnd('.').ToUpperInvariant();

    private static string ShortName(string? name)
    {
        string normalized = Normalize(name);
        int dot = normalized.IndexOf('.');
        return dot >= 0 ? normalized[..dot] : normalized;
    }

    public static void RequireExpectedHost(DiscoveredServer expected, string? actualHostName, string? actualFqdn)
    {
        string expectedShort = ShortName(!string.IsNullOrWhiteSpace(expected.HostName) ? expected.HostName : expected.Fqdn);
        string observedShort = ShortName(!string.IsNullOrWhiteSpace(actualHostName) ? actualHostName : actualFqdn);
        if (expectedShort.Length == 0 || observedShort.Length == 0 ||
            !string.Equals(expectedShort, observedShort, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException(
                $"Windows identity mismatch: expected '{expected.HostName}' / '{expected.Fqdn}' " +
                $"(DeviceId={expected.DeviceId}, IP={expected.HostIp}), observed '{actualHostName}' / '{actualFqdn}'. " +
                "No metrics or events may be assigned to this DeviceId.");
        }
        // A change of DNS domain is never silently accepted if both hosts supply qualified names.
        string expectedFull = Normalize(expected.Fqdn);
        string observedFull = Normalize(actualFqdn);
        if (expectedFull.Contains('.') && observedFull.Contains('.') &&
            !string.Equals(expectedFull, observedFull, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException(
                $"Windows FQDN mismatch: expected '{expected.Fqdn}', observed '{actualFqdn}' " +
                $"via {expected.HostIp}; no data is published for DeviceId={expected.DeviceId}.");
        }
    }

    public static void RequireEventOrigin(DiscoveredServer expected, string? eventMachineName)
    {
        // System/Application records normally contain Computer/MachineName. Do not invent
        // a host identity when event XML lacks one; the management host has already been verified.
        if (string.IsNullOrWhiteSpace(eventMachineName)) return;
        RequireExpectedHost(expected, eventMachineName, eventMachineName);
    }
}
