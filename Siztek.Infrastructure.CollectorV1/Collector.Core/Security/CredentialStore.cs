using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Siztek.Infrastructure.Collector.Models;

namespace Siztek.Infrastructure.Collector.Security;

// Windows DPAPI machine-scope credential store. Credentials never leave the Collector host.
// Credential profiles are reusable only for the same connection type. Never display passwords in the UI.
public sealed record ReusableCredentialProfile(string Key, string UserName)
{
    public string Display => $"{UserName}   ({Key})";
}
public sealed record CredentialAssignment(string Category, string Endpoint, string UserName, string Password, string Method = "Auto");

public sealed class CredentialStore
{
    private readonly string _path;
    private static readonly object _sync = new();

    public CredentialStore()
    {
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Siztek", "InfrastructureCollector");
        string secureRoot = Path.Combine(root, "Secure");
        Directory.CreateDirectory(secureRoot);
        HardenSecureDirectory(secureRoot);
        _path = Path.Combine(secureRoot, "credentials.dat");

        // One-time migration from the older root-level store. Data remains DPAPI LocalMachine protected.
        string legacy = Path.Combine(root, "credentials.dat");
        if (!File.Exists(_path) && File.Exists(legacy))
        {
            HardenCredentialFile(legacy);
            File.Copy(legacy, _path, overwrite: false);
        }
        if (File.Exists(_path)) HardenCredentialFile(_path);
    }

    public bool TryGetServerHardware(string ipAddress, out ServerHardwareCredential credential)
    {
        credential = new();
        lock (_sync)
        {
            Dictionary<string, StoredCredential> data = Load();
            if (!data.TryGetValue(Key(ipAddress), out StoredCredential? stored)) return false;
            try
            {
                credential.UserName = Unprotect(stored.UserName);
                credential.Password = Unprotect(stored.Password);
                return true;
            }
            catch { return false; }
        }
    }

    public void SaveServerHardware(string ipAddress, string userName, string password)
    {
        lock (_sync)
        {
            Dictionary<string, StoredCredential> data = Load();
            data[Key(ipAddress)] = new StoredCredential { UserName = Protect(userName), Password = Protect(password), UpdatedAt = DateTimeOffset.Now };
            Write(data);
        }
    }

    public bool TryGetVMware(string endpoint, out VMwareCredential credential)
    {
        credential = new();
        lock (_sync)
        {
            Dictionary<string, StoredCredential> data = Load();
            if (!data.TryGetValue(VMwareKey(endpoint), out StoredCredential? stored)) return false;
            try
            {
                credential.UserName = Unprotect(stored.UserName);
                credential.Password = Unprotect(stored.Password);
                return true;
            }
            catch { return false; }
        }
    }

    public void SaveVMware(string endpoint, string userName, string password)
    {
        lock (_sync)
        {
            Dictionary<string, StoredCredential> data = Load();
            data[VMwareKey(endpoint)] = new StoredCredential { UserName = Protect(userName), Password = Protect(password), UpdatedAt = DateTimeOffset.Now };
            Write(data);
        }
    }

    public void SaveWindowsWinRm(string endpoint, string userName, string password, string method = "Auto")
    {
        if (string.IsNullOrWhiteSpace(endpoint) || string.IsNullOrWhiteSpace(userName) || string.IsNullOrEmpty(password))
            throw new ArgumentException("WinRM endpoint/username/password required.");
        lock (_sync)
        {
            var data = Load();
            data["WindowsWinRM|" + endpoint.Trim().ToLowerInvariant()] = new StoredCredential
            {
                UserName = Protect(userName), Password = Protect(password), UpdatedAt = DateTimeOffset.Now,
                Method = NormalizeWindowsMethod(method)
            };
            Write(data);
        }
    }

    public bool TryGetWindowsWinRm(string endpoint, out string userName, out string password)
    {
        userName = ""; password = "";
        lock (_sync)
        {
            var data = Load();
            if (!data.TryGetValue("WindowsWinRM|" + endpoint.Trim().ToLowerInvariant(), out var stored)) return false;
            try { userName = Unprotect(stored.UserName); password = Unprotect(stored.Password); return true; }
            catch { return false; }
        }
    }

    private static string PrefixFor(string category)
    {
        if (category.Equals("Windows", StringComparison.OrdinalIgnoreCase) ||
            category.Equals("Backup", StringComparison.OrdinalIgnoreCase)) return "WindowsWinRM|";
        if (category.Equals("VMware", StringComparison.OrdinalIgnoreCase)) return "VMware|";
        if (category.Equals("Hardware", StringComparison.OrdinalIgnoreCase)) return "ServerHardware|";
        throw new ArgumentException("Unsupported credential type: " + category);
    }

    private static string NormalizeWindowsMethod(string? method) => method switch
    {
        "WMI" => "WMI", "WinRM" => "WinRM", _ => "Auto"
    };

    // Only matching Windows, VMware or Redfish credentials can be offered for reuse.
    // A Central SFTP secret is never eligible for device authentication.
    public IReadOnlyList<ReusableCredentialProfile> ListReusableProfiles(string category)
    {
        string prefix = PrefixFor(category);
        lock (_sync)
        {
            return Load().Where(x => x.Key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                .Select(x =>
                {
                    try { return new ReusableCredentialProfile(x.Key, Unprotect(x.Value.UserName)); }
                    catch { return null; }
                }).OfType<ReusableCredentialProfile>()
                .OrderBy(x => x.UserName, StringComparer.OrdinalIgnoreCase)
                .ThenBy(x => x.Key, StringComparer.OrdinalIgnoreCase).ToList();
        }
    }

    public bool TryGetReusableProfile(string category, string profileKey,
        out string userName, out string password, out string method)
    {
        userName = password = ""; method = "Auto";
        string prefix = PrefixFor(category);
        if (!profileKey.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return false;
        lock (_sync)
        {
            if (!Load().TryGetValue(profileKey, out var stored)) return false;
            try
            {
                userName = Unprotect(stored.UserName);
                password = Unprotect(stored.Password);
                method = NormalizeWindowsMethod(stored.Method);
                return !string.IsNullOrWhiteSpace(userName) && password.Length > 0;
            }
            catch { userName = password = ""; return false; }
        }
    }

    public bool TryGetWindowsMethod(string endpoint, out string method)
    {
        method = "Auto";
        lock (_sync)
        {
            if (!Load().TryGetValue("WindowsWinRM|" + endpoint.Trim().ToLowerInvariant(), out var entry))
                return false;
            method = NormalizeWindowsMethod(entry.Method);
            return true;
        }
    }

    // Atomically install all verified assignments. If an encryption/write fails,
    // credentials.dat is not overwritten with only a subset of the new selection.
    public void SaveValidatedAssignments(IEnumerable<CredentialAssignment> assignments)
    {
        var pending = assignments.ToList();
        foreach (var entry in pending)
        {
            _ = PrefixFor(entry.Category);
            if (string.IsNullOrWhiteSpace(entry.Endpoint) || string.IsNullOrWhiteSpace(entry.UserName) ||
                string.IsNullOrEmpty(entry.Password))
                throw new ArgumentException("An assignment is missing an endpoint, username or password.");
        }
        lock (_sync)
        {
            var data = Load();
            foreach (var entry in pending)
            {
                string key = PrefixFor(entry.Category) + entry.Endpoint.Trim().ToLowerInvariant();
                data[key] = new StoredCredential
                {
                    UserName = Protect(entry.UserName), Password = Protect(entry.Password),
                    Method = entry.Category is "Windows" or "Backup" ? NormalizeWindowsMethod(entry.Method) : "Auto",
                    UpdatedAt = DateTimeOffset.Now
                };
            }
            if (pending.Count > 0) Write(data);
        }
    }

    private const string CentralSftpKey = "CentralSftp|default";

    // All customer and Central credentials share credentials.dat, with separate DPAPI-protected records.
    public bool TryGetCentralSftp(out string userName, out string password)
    {
        userName = ""; password = "";
        lock (_sync)
        {
            var data = Load();
            if (!data.TryGetValue(CentralSftpKey, out var stored)) return false;
            try
            {
                userName = Unprotect(stored.UserName);
                password = Unprotect(stored.Password);
                return userName.Length > 0 && password.Length > 0;
            }
            catch { userName = ""; password = ""; return false; }
        }
    }

    public void SaveCentralSftp(string userName, string password)
    {
        if (string.IsNullOrWhiteSpace(userName) || string.IsNullOrEmpty(password))
            throw new ArgumentException("SFTP username/password required.");
        lock (_sync)
        {
            var data = Load();
            data[CentralSftpKey] = new StoredCredential
            {
                UserName = Protect(userName), Password = Protect(password), UpdatedAt = DateTimeOffset.Now
            };
            Write(data);
        }
    }

    public bool RemoveVMware(string endpoint)
    {
        lock (_sync)
        {
            Dictionary<string, StoredCredential> data = Load();
            bool removed = data.Remove(VMwareKey(endpoint));
            if (removed) Write(data);
            return removed;
        }
    }

    public bool RemoveServerHardware(string ipAddress)
    {
        lock (_sync)
        {
            Dictionary<string, StoredCredential> data = Load();
            bool removed = data.Remove(Key(ipAddress));
            if (removed) Write(data);
            return removed;
        }
    }

    // Expose only key and username, never decrypted passwords, to maintenance UI.
    public IReadOnlyList<(string Key, string UserName)> ListExistingCredentials()
    {
        lock (_sync)
        {
            return Load().Select(entry =>
            {
                string username;
                try { username = Unprotect(entry.Value.UserName); }
                catch { username = "(unreadable)"; }
                return (entry.Key, username);
            }).OrderBy(x => x.Key, StringComparer.OrdinalIgnoreCase).ToList();
        }
    }

    public void UpdateExistingCredential(string key, string username, string? newPassword)
    {
        lock (_sync)
        {
            var data = Load();
            if (!data.TryGetValue(key, out var stored))
                throw new InvalidOperationException("Credential record does not exist.");
            if (string.IsNullOrWhiteSpace(username)) throw new ArgumentException("Username required.");
            // Empty password means preserve existing secret. Never expose the old password in UI.
            stored.UserName = Protect(username);
            if (!string.IsNullOrEmpty(newPassword)) stored.Password = Protect(newPassword);
            stored.UpdatedAt = DateTimeOffset.Now;
            data[key] = stored;
            Write(data);
        }
    }

    private static readonly string[] AllowedCredentialSids = ["S-1-5-18", "S-1-5-32-544"];

    internal static bool CanReadCredentialByPolicy(string sid) =>
        AllowedCredentialSids.Contains(sid, StringComparer.OrdinalIgnoreCase);

    private static void HardenSecureDirectory(string path)
    {
        var directory = new DirectoryInfo(path);
        if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Credential directory cannot be a reparse point.");
        DirectorySecurity acl = directory.GetAccessControl();
        if (HasSecureAcl(acl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit)) return;
        var secured = new DirectorySecurity();
        ApplyCredentialAcl(secured, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit);
        directory.SetAccessControl(secured);
        if (!HasSecureAcl(directory.GetAccessControl(), InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit))
            throw new UnauthorizedAccessException("Credential directory ACL verification failed.");
    }

    private static void HardenCredentialFile(string path)
    {
        var file = new FileInfo(path);
        if ((file.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Credential file cannot be a reparse point.");
        var acl = file.GetAccessControl();
        if (HasSecureAcl(acl, InheritanceFlags.None)) return;
        var secured = new FileSecurity();
        ApplyCredentialAcl(secured, InheritanceFlags.None);
        file.SetAccessControl(secured);
        if (!HasSecureAcl(file.GetAccessControl(), InheritanceFlags.None))
            throw new UnauthorizedAccessException("Credential file ACL verification failed.");
    }

    private static void ApplyCredentialAcl(FileSystemSecurity acl, InheritanceFlags inheritance)
    {
        acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (string sid in AllowedCredentialSids)
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid), FileSystemRights.FullControl,
                inheritance, PropagationFlags.None, AccessControlType.Allow));
    }

    private static bool HasSecureAcl(FileSystemSecurity acl, InheritanceFlags inheritance)
    {
        var rules = acl.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>().ToArray();
        return acl.AreAccessRulesProtected &&
            rules.All(rule => rule.AccessControlType == AccessControlType.Allow &&
                CanReadCredentialByPolicy(rule.IdentityReference.Value)) &&
            AllowedCredentialSids.All(sid => rules.Any(rule => rule.IdentityReference.Value == sid &&
                (rule.FileSystemRights & FileSystemRights.FullControl) == FileSystemRights.FullControl &&
                rule.InheritanceFlags == inheritance && rule.PropagationFlags == PropagationFlags.None));
    }

    private void Write(Dictionary<string, StoredCredential> data)
    {
        string temp = _path + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(data, new JsonSerializerOptions { WriteIndented = true }), Encoding.UTF8);
        HardenCredentialFile(temp);
        File.Move(temp, _path, true);
    }

    private Dictionary<string, StoredCredential> Load()
    {
        try
        {
            if (!File.Exists(_path)) return new(StringComparer.OrdinalIgnoreCase);
            return JsonSerializer.Deserialize<Dictionary<string, StoredCredential>>(File.ReadAllText(_path))
                   ?? new(StringComparer.OrdinalIgnoreCase);
        }
        catch (Exception ex) { throw new InvalidDataException("credentials.dat could not be read. Refusing to overwrite existing credentials.", ex); }
    }

    private static string Key(string ip) => "ServerHardware|" + ip.Trim().ToLowerInvariant();
    private static string VMwareKey(string endpoint) => "VMware|" + endpoint.Trim().ToLowerInvariant();

    private static string Protect(string plain)
    {
        byte[] input = Encoding.UTF8.GetBytes(plain);
        DATA_BLOB inBlob = Blob(input), outBlob = default;
        try
        {
            if (!CryptProtectData(ref inBlob, "Siztek Infrastructure Collector", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 0x4, ref outBlob))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            byte[] encrypted = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, encrypted, 0, encrypted.Length);
            return Convert.ToBase64String(encrypted);
        }
        finally { Free(ref inBlob); Free(ref outBlob); }
    }

    private static string Unprotect(string encoded)
    {
        byte[] input = Convert.FromBase64String(encoded);
        DATA_BLOB inBlob = Blob(input), outBlob = default;
        try
        {
            if (!CryptUnprotectData(ref inBlob, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 0x4, ref outBlob))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            byte[] plain = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, plain, 0, plain.Length);
            return Encoding.UTF8.GetString(plain);
        }
        finally { Free(ref inBlob); Free(ref outBlob); }
    }

    private static DATA_BLOB Blob(byte[] bytes)
    {
        IntPtr ptr = Marshal.AllocHGlobal(bytes.Length);
        Marshal.Copy(bytes, 0, ptr, bytes.Length);
        return new DATA_BLOB { cbData = bytes.Length, pbData = ptr };
    }
    private static void Free(ref DATA_BLOB blob) { if (blob.pbData != IntPtr.Zero) Marshal.FreeHGlobal(blob.pbData); blob.pbData = IntPtr.Zero; blob.cbData = 0; }

    [StructLayout(LayoutKind.Sequential)] private struct DATA_BLOB { public int cbData; public IntPtr pbData; }
    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool CryptProtectData(ref DATA_BLOB pDataIn, string? szDataDescr, IntPtr pOptionalEntropy, IntPtr pvReserved, IntPtr pPromptStruct, int dwFlags, ref DATA_BLOB pDataOut);
    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool CryptUnprotectData(ref DATA_BLOB pDataIn, IntPtr ppszDataDescr, IntPtr pOptionalEntropy, IntPtr pvReserved, IntPtr pPromptStruct, int dwFlags, ref DATA_BLOB pDataOut);

    private sealed class StoredCredential { public string UserName { get; set; } = string.Empty; public string Password { get; set; } = string.Empty; public DateTimeOffset UpdatedAt { get; set; } public string Method { get; set; } = "Auto"; }
}
