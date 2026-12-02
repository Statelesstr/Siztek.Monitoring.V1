using System.Net;
using System.Text;

namespace Siztek.Infrastructure.AlertV1;

/// <summary>
/// V1.5.1: customer status mail mirrors Monitoring tabs: HW, O/S, VMware, Backup.
/// Severity and measurement freshness are independent; historical findings keep
/// their last observed severity and are explicitly marked LAST KNOWN.
/// </summary>
public static class HtmlReport
{
    private sealed record MailLine(string Group, string Severity, string Heading, string Host,
        string IP, string Detail, DateTime ObservedUtc, bool LastKnown);

    private static string E(string? value) => WebUtility.HtmlEncode(value ?? "");

    private static string GroupFor(string category) => category.ToUpperInvariant() switch
    {
        "HARDWARE" or "HW" or "SERVER_HARDWARE" => "HW",
        "VM_POWER" or "ESXI_DATA_STALE" or "VMWARE" or "DATASTORE" => "VMware",
        "BACKUP" or "VEEAM" => "Backup",
        _ => "O/S" // Windows CPU, RAM, disk, telemetry and collector availability
    };

    private static string HeadingFor(string category) => category.ToUpperInvariant() switch
    {
        "HARDWARE" => "Server Hardware",
        "CPU" => "CPU Usage", "MEMORY" => "Memory Usage", "RAM" => "Memory Usage",
        "DISK" => "Disk Capacity", "WINDOWS_DATA_STALE" => "Windows Telemetry",
        "ESXI_DATA_STALE" => "ESXi Telemetry", "VM_POWER" => "VM Power",
        "COLLECTOR_OFFLINE" => "Collector Connectivity", "BACKUP" => "Veeam Backup",
        _ => category.Replace('_', ' ')
    };

    private static IEnumerable<MailLine> Lines(AlertBundle batch)
    {
        foreach (var a in batch.Items.Where(x => x.Severity is "CRITICAL" or "WARNING"))
            yield return new MailLine(GroupFor(a.Category), a.Severity, HeadingFor(a.Category),
                a.Host, a.IP, a.Message, a.ObservedUtc,
                a.Message.Contains("LAST KNOWN", StringComparison.OrdinalIgnoreCase));

        // ReviewHost is not a severity. Each finding retains its own original
        // WARNING/CRITICAL and remains under the HW category, marked LAST KNOWN.
        foreach (var host in batch.Reviews)
            foreach (var finding in host.Findings.Where(x => x.Severity is "CRITICAL" or "WARNING"))
                yield return new MailLine("HW", finding.Severity, finding.Component,
                    "Hardware host", host.IP, finding.Description, host.LastReadingUtc, true);
    }

    private static string Entry(MailLine a)
    {
        string color = a.Severity == "CRITICAL" ? "#B42332" : "#A76E0D";
        string bg = a.Severity == "CRITICAL" ? "#FFF5F5" : "#FFFBF2";
        string freshness = a.LastKnown ? "LAST KNOWN - current state unverified" : "CURRENT / latest evaluated";
        string hostLine = string.IsNullOrWhiteSpace(a.IP) ? E(a.Host) : E(a.Host) + " &middot; " + E(a.IP);
        return "<tr><td style=\"padding:7px 0\"><table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"background:" + bg + ";border-left:4px solid " + color + "\"><tr><td style=\"padding:11px 13px\">" +
            "<div style=\"font:700 11px Segoe UI,Arial,sans-serif;color:" + color + "\">" + E(a.Severity) + " &middot; " + E(a.Heading) + "</div>" +
            "<div style=\"font:700 12px Segoe UI,Arial,sans-serif;color:#233C54;margin-top:4px\">" + hostLine + "</div>" +
            "<div style=\"font:11px/17px Segoe UI,Arial,sans-serif;color:#364B5F;margin-top:5px;overflow-wrap:anywhere;word-break:break-word\">" + E(a.Detail) + "</div>" +
            "<div style=\"font:10px/16px Segoe UI,Arial,sans-serif;color:#697C8D;margin-top:6px\">" + E(freshness) + " &middot; Last observation: " + E(a.ObservedUtc.ToString("yyyy-MM-dd HH:mm")) + " UTC</div>" +
            "</td></tr></table></td></tr>";
    }

    private static void GroupSection(StringBuilder html, string group, List<MailLine> lines)
    {
        var critical = lines.Where(a => a.Severity == "CRITICAL").ToList();
        var warning = lines.Where(a => a.Severity == "WARNING").ToList();
        html.Append("<tr><td style=\"padding:22px 22px 4px;font:700 15px Segoe UI,Arial,sans-serif;color:#243A52;border-top:1px solid #E9EDF2\">" + E(group) +
            " <span style=\"font:400 11px Segoe UI,Arial,sans-serif;color:#738497\">" + critical.Count + " Critical &middot; " + warning.Count + " Warning</span></td></tr>");
        html.Append("<tr><td style=\"padding:2px 22px 10px\"><table role=\"presentation\" cellspacing=\"0\" cellpadding=\"0\" width=\"100%\">");
        foreach (var item in critical.OrderBy(x => x.Host, StringComparer.OrdinalIgnoreCase).ThenBy(x => x.Heading, StringComparer.OrdinalIgnoreCase))
            html.Append(Entry(item));
        foreach (var item in warning.OrderBy(x => x.Host, StringComparer.OrdinalIgnoreCase).ThenBy(x => x.Heading, StringComparer.OrdinalIgnoreCase))
            html.Append(Entry(item));
        if (lines.Count == 0)
            html.Append("<tr><td style=\"padding:9px 0;font:11px Segoe UI,Arial,sans-serif;color:#277753\">No identified issues</td></tr>");
        html.Append("</table></td></tr>");
    }

    private static string RecoveryEntry(Alert a) =>
        "<tr><td style=\"padding:9px 0;border-bottom:1px solid #E9EDF2;font:11px/17px Segoe UI,Arial,sans-serif;color:#344D63\">" +
        "<b style=\"color:#227A55\">RECOVERED &middot; " + E(GroupFor(a.Category)) + " / " + E(HeadingFor(a.Category)) + "</b>" +
        "<div><b>" + E(a.Host) + "</b>" + (string.IsNullOrWhiteSpace(a.IP) ? "" : " &middot; " + E(a.IP)) + "</div>" +
        "<div>" + E(a.Message) + "</div></td></tr>";

    public static string Render(AlertBundle batch)
    {
        var all = Lines(batch).ToList();
        int critical = all.Count(a => a.Severity == "CRITICAL");
        int warning = all.Count(a => a.Severity == "WARNING");
        int lastKnown = all.Count(a => a.LastKnown);
        var html = new StringBuilder();
        html.Append("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"></head>");
        html.Append("<body style=\"margin:0;background:#F0F3F7;font-family:Segoe UI,Arial,sans-serif;color:#26384B\"><table role=\"presentation\" bgcolor=\"#F0F3F7\" width=\"100%\"><tr><td align=\"center\" style=\"padding:20px 8px\"><table role=\"presentation\" style=\"width:100%;max-width:620px;background:#fff;border:1px solid #E1E8EE\" width=\"620\" cellspacing=\"0\" cellpadding=\"0\">");
        string title = string.IsNullOrWhiteSpace(batch.Site) ? "Infrastructure Status" : batch.Site + " - Infrastructure Status";
        string kind = batch.Kind == "DailyDigest" ? "DAILY STATUS REPORT" : "ALARM CHANGE NOTIFICATION";
        html.Append("<tr><td bgcolor=\"#17283E\" style=\"padding:21px 23px\"><div style=\"font:700 10px Segoe UI,Arial,sans-serif;letter-spacing:1.4px;color:#7BC5EF\">SIZTEK ALERT &middot; " + E(kind) + "</div><div style=\"margin-top:7px;font:700 21px Segoe UI,Arial,sans-serif;color:#FFFFFF\">" + E(title) + "</div><div style=\"margin-top:7px;font:11px Segoe UI,Arial,sans-serif;color:#CBD8E5\">" + E(batch.CreatedUtc.AddHours(3).ToString("yyyy-MM-dd HH:mm")) + " TRT &middot; PRODUCTION</div></td></tr>");
        html.Append("<tr><td style=\"padding:19px 22px 13px\"><table role=\"presentation\" width=\"100%\"><tr>");
        foreach (var stat in new[] { (critical, "CRITICAL", "#BB2938"), (warning, "WARNING", "#B87A10"), (lastKnown, "LAST KNOWN", "#306CAE") })
            html.Append("<td align=\"center\" width=\"33%\"><div style=\"font:700 27px Segoe UI,Arial,sans-serif;color:" + stat.Item3 + "\">" + stat.Item1 + "</div><div style=\"font:700 10px Segoe UI,Arial,sans-serif;color:" + stat.Item3 + "\">" + stat.Item2 + "</div></td>");
        html.Append("</tr></table></td></tr>");
        html.Append("<tr><td style=\"padding:0 22px 10px;font:10px/16px Segoe UI,Arial,sans-serif;color:#718194\">LAST KNOWN is a freshness label, not another alarm severity. Severity counts include current and last-known findings.</td></tr>");
        foreach (var group in new[] { "HW", "O/S", "VMware", "Backup" })
            GroupSection(html, group, all.Where(x => x.Group == group).ToList());
        if (batch.Recoveries.Count > 0)
        {
            html.Append("<tr><td style=\"padding:21px 22px 5px;font:700 14px Segoe UI,Arial,sans-serif;color:#227A55\">RECOVERED (" + batch.Recoveries.Count + ")</td></tr>");
            html.Append("<tr><td style=\"padding:0 22px\"><table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\">");
            foreach (var recovered in batch.Recoveries) html.Append(RecoveryEntry(recovered));
            html.Append("</table></td></tr>");
        }
        foreach (var notice in batch.Items.Where(x => x.Severity == "INFO"))
        {
            html.Append("<tr><td style=\"padding:9px 22px;font:11px/17px Segoe UI,Arial,sans-serif;color:#54718F\">INFO &middot; " + E(GroupFor(notice.Category)) + " &middot; " + E(notice.Host) + ": " + E(notice.Message) + "</td></tr>");
        }
        if (all.Count == 0)
            html.Append("<tr><td style=\"padding:10px 22px;font:700 12px Segoe UI,Arial,sans-serif;color:#227A55\">ALL CLEAR - No currently identified CRITICAL or WARNING findings in this snapshot.</td></tr>");
        html.Append("<tr><td style=\"padding:23px;color:#8492A1;font:10px Segoe UI,Arial,sans-serif;border-top:1px solid #E7EBF1\">Siztek Alert &nbsp; | &nbsp; Automated Infrastructure Notification &nbsp; | &nbsp; Graph Accepted is not delivery confirmation</td></tr>");
        html.Append("</table></td></tr></table></body></html>");
        return html.ToString();
    }
}
