using System.Globalization;
using System.Security.Claims;
using System.Security.Principal;

public sealed class CustomerAccess(IConfiguration configuration)
{
    private readonly string? operatorGroup = configuration["Dashboard:OperatorGroup"];

    private readonly Dictionary<int, string> customerGroups = configuration.GetSection("Dashboard:CustomerGroups")
        .GetChildren()
        .Where(entry => int.TryParse(entry.Key, NumberStyles.None, CultureInfo.InvariantCulture, out int id)
            && id > 0 && !string.IsNullOrWhiteSpace(entry.Value))
        .ToDictionary(entry => int.Parse(entry.Key, CultureInfo.InvariantCulture), entry => entry.Value!.Trim());

    // ClaimsPrincipal.IsInRole does not always evaluate Windows token groups as
    // WindowsPrincipal.IsInRole does under IIS Windows Authentication. Keep the
    // existing policy, but evaluate it against the authenticated Windows token.
    private static bool IsMember(ClaimsPrincipal user, string? group)
    {
        if (user.Identity?.IsAuthenticated != true || string.IsNullOrWhiteSpace(group))
            return false;

        group = group.Trim();
        if (user.IsInRole(group))
            return true;

        // Read the request identity only. Never use WindowsIdentity.GetCurrent(),
        // which would evaluate the application pool identity, not the visitor.
        if (user.Identity is not WindowsIdentity windowsIdentity)
            return false;

        var windowsPrincipal = new WindowsPrincipal(windowsIdentity);
        if (windowsPrincipal.IsInRole(group))
            return true;

        // Windows groups are stored as SIDs in the access token. Resolve an
        // explicitly configured domain group to SID and test the token groups.
        try
        {
            var sid = (SecurityIdentifier)new NTAccount(group).Translate(typeof(SecurityIdentifier));
            return windowsPrincipal.IsInRole(sid);
        }
        catch (IdentityNotMappedException)
        {
            return false;
        }
        catch (SystemException)
        {
            return false;
        }
    }

    public bool IsOperator(ClaimsPrincipal user) => IsMember(user, operatorGroup);

    public bool CanEnter(ClaimsPrincipal user) =>
        user.Identity?.IsAuthenticated == true &&
        (IsOperator(user) || customerGroups.Values.Any(group => IsMember(user, group)));

    public bool CanRead(ClaimsPrincipal user, int customerId) =>
        user.Identity?.IsAuthenticated == true && customerId > 0 &&
        (IsOperator(user) ||
         (customerGroups.TryGetValue(customerId, out string? group) && IsMember(user, group)));
}
