using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Siztek.Infrastructure.Collector.Models;
using Siztek.Infrastructure.Collector.Security;

namespace Siztek.Infrastructure.Collector.Monitoring;

public sealed record WindowsEventCursor(long RecordId, DateTimeOffset Time, string BookmarkXml);

public sealed class WindowsEventBookmarks(string directory, CredentialStore credentials)
{
    private const int PageSize = 256;
    private static readonly string[] Channels = ["System", "Application"];

    public void Collect(DiscoveredServer device, string deviceKey, Action<IReadOnlyList<CollectedEvent>> publish, CancellationToken token)
    {
        string computer = string.IsNullOrWhiteSpace(device.Fqdn) ? device.HostIp : device.Fqdn;
        using EventLogSession session = OpenSession(computer, device.HostIp);
        foreach (string channel in Channels)
        {
            token.ThrowIfCancellationRequested();
            ReadChannel(session, channel, deviceKey, device, publish, token);
        }
    }

    private EventLogSession OpenSession(string computer, string address)
    {
        if (!credentials.TryGetWindowsWinRm(address, out string user, out string password))
            return new EventLogSession(computer);
        string? domain = null;
        int separator = user.IndexOf('\\');
        if (separator >= 0)
        {
            domain = user[..separator];
            user = user[(separator + 1)..];
        }
        using var secret = new SecureString();
        foreach (char ch in password) secret.AppendChar(ch);
        secret.MakeReadOnly();
        return new EventLogSession(computer, domain, user, secret, SessionAuthentication.Default);
    }

    private void ReadChannel(EventLogSession session, string channel, string deviceKey,
        DiscoveredServer device, Action<IReadOnlyList<CollectedEvent>> publish, CancellationToken token)
    {
        string key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(deviceKey + ":" + channel)));
        string path = Path.Combine(directory, key + ".bookmark.json");
        WindowsEventCursor? cursor = File.Exists(path) ? JsonSerializer.Deserialize<WindowsEventCursor>(File.ReadAllText(path)) : null;
        DateTimeOffset now = DateTimeOffset.UtcNow;
        bool current = false;
        if (cursor is not null)
        {
            var probe = new EventLogQuery(channel, PathType.LogName,
                $"*[System[EventRecordID={cursor.RecordId.ToString(CultureInfo.InvariantCulture)}]]") { Session = session };
            using var lookup = new EventLogReader(probe);
            using var record = lookup.ReadEvent();
            current = CanResume(cursor, record?.RecordId, record?.TimeCreated is DateTime time ? new DateTimeOffset(time) : null);
        }

        DateTimeOffset start = cursor is null ? now.AddDays(-1) : now.AddDays(-30);
        long auditFailure = (long)StandardEventKeywords.AuditFailure;
        string range = $"TimeCreated[@SystemTime >= '{start.UtcDateTime:O}' and @SystemTime <= '{now.UtcDateTime:O}']";
        var query = new EventLogQuery(channel, PathType.LogName, $"*[System[{range} and (Level=2 or band(Keywords,{auditFailure}))]]")
            { Session = session };
        using var reader = current ? new EventLogReader(query, new EventBookmark(cursor!.BookmarkXml)) : new EventLogReader(query);
        reader.BatchSize = PageSize;

        DrainPages(() =>
        {
            using var record = reader.ReadEvent(TimeSpan.FromSeconds(20));
            if (record is null) return null;
            if (record.RecordId is not long id || record.TimeCreated is not DateTime created)
                throw new InvalidDataException($"Event record identity is missing in {channel}.");
            // Even if DNS/HA routing changes behind EventLogSession, never label
            // another machine's event with this device's AD objectGUID.
            WindowsIdentityGuard.RequireEventOrigin(device, record.MachineName);
            string description;
            try { description = record.FormatDescription() ?? ""; }
            catch (EventLogException) { description = ""; }
            return (new WindowsEventCursor(id, new DateTimeOffset(created), record.Bookmark.BookmarkXml), new CollectedEvent
            {
                Time = created, LogName = channel, RecordNumber = id.ToString(CultureInfo.InvariantCulture),
                Source = record.ProviderName ?? "", EventId = record.Id.ToString(CultureInfo.InvariantCulture),
                Type = ((record.Keywords ?? 0) & auditFailure) != 0 ? "FailureAudit" : "Error", Message = description
            });
        }, (end, page) => PersistPage(path, end, () => publish(page)), token);
    }

    internal static void DrainPages(Func<(WindowsEventCursor Cursor, CollectedEvent Event)?> read,
        Action<WindowsEventCursor, IReadOnlyList<CollectedEvent>> commit, CancellationToken token)
    {
        while (true)
        {
            var page = new List<CollectedEvent>(PageSize);
            WindowsEventCursor? end = null;
            while (page.Count < PageSize)
            {
                token.ThrowIfCancellationRequested();
                var item = read();
                if (!item.HasValue) break;
                end = item.Value.Cursor;
                page.Add(item.Value.Event);
            }
            if (end is null) return;
            commit(end, page);
            if (page.Count < PageSize) return;
        }
    }

    internal static bool CanResume(WindowsEventCursor cursor, long? record, DateTimeOffset? time) =>
        record == cursor.RecordId && time == cursor.Time && !string.IsNullOrWhiteSpace(cursor.BookmarkXml);

    internal static void PersistPage(string path, WindowsEventCursor cursor, Action publish)
    {
        publish();
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        string temporary = path + ".tmp";
        File.WriteAllText(temporary, JsonSerializer.Serialize(cursor));
        File.Move(temporary, path, overwrite: true);
    }
}