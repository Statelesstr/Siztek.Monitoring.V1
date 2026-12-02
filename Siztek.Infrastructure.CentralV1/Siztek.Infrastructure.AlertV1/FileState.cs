using System.Text;
using System.Text.Json;

namespace Siztek.Infrastructure.AlertV1;

public static class FileState
{
    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true, PropertyNameCaseInsensitive = true };
    public static string Data(AlertOptions c) => Path.Combine(c.Root, "Data");
    public static string Queue(AlertOptions c, string stage) => Path.Combine(c.Root, "Queue", stage);
    public static void Ensure(AlertOptions c)
    {
        Directory.CreateDirectory(Data(c));
        foreach (var dir in new[] { "Pending", "Processing", "Sent", "Failed", "Uncertain" }) Directory.CreateDirectory(Queue(c,dir));
        Directory.CreateDirectory(Path.Combine(c.Root,"Archive"));
        Directory.CreateDirectory(Path.Combine(c.Root,"Logs"));
    }
    public static string StatePath(AlertOptions c) => Path.Combine(Data(c), "alert_state_v13.json");
    public static AlertState Load(AlertOptions c) => JsonSerializer.Deserialize<AlertState>(File.ReadAllText(StatePath(c)), Options) ?? throw new InvalidDataException("Empty state file");
    public static T Read<T>(string filename) => JsonSerializer.Deserialize<T>(File.ReadAllText(filename), Options) ?? throw new InvalidDataException(filename);
    public static void Write<T>(string filename, T item)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(filename)!);
        string tmp=filename+"."+Guid.NewGuid().ToString("N")+".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(item,Options),new UTF8Encoding(false));
        try { File.Move(tmp,filename,true); } finally { if(File.Exists(tmp)) File.Delete(tmp); }
    }
    public static void Enqueue(AlertOptions c, AlertBundle bundle)
    {
        string name=bundle.Id+".json";
        Write(Path.Combine(Queue(c,"Pending"),name),bundle);
    }
}
