namespace Siztek.Infrastructure.Collector.Discovery;

public static class DiscoveryRetention
{
    public static List<T> PreserveMissingApproved<T>(IEnumerable<T> observed, IEnumerable<T> previous,
        IEnumerable<string> approved, Func<T, string> identity)
    {
        var keys = approved.ToHashSet(StringComparer.OrdinalIgnoreCase);
        return observed.Concat(previous.Where(item => keys.Contains(identity(item))))
            .DistinctBy(identity, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }
}