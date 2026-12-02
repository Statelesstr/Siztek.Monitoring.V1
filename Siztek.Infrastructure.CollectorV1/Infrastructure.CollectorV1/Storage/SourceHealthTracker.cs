using System.Text.Json;

namespace Siztek.Infrastructure.Collector.Storage;

public enum SourceHealthTransitionType
{
    None,
    Failure,
    Recovery
}

public sealed record SourceHealthTransition(SourceHealthTransitionType Type, string IncidentId, DateTimeOffset Timestamp, string Error);

public sealed class SourceHealthTracker
{
    private sealed class SourceState
    {
        public bool HasEverSucceeded { get; set; }
        public bool IsFailed { get; set; }
        public bool FailureEventRaised { get; set; }
        public string IncidentId { get; set; } = string.Empty;
        public string LastError { get; set; } = string.Empty;
        public DateTimeOffset? LastSuccess { get; set; }
        public DateTimeOffset? IncidentStartedAt { get; set; }
        public DateTimeOffset? LastFailure { get; set; }
    }

    private readonly object _gate = new();
    private readonly string _path;
    private readonly ILogger<SourceHealthTracker> _logger;
    private Dictionary<string, SourceState> _states;

    public SourceHealthTracker(ILogger<SourceHealthTracker> logger)
        : this(logger, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Siztek", "InfrastructureCollector", "Data", "Reference")) { }

    public SourceHealthTracker(ILogger<SourceHealthTracker> logger, string referenceDirectory)
    {
        _logger = logger;
        Directory.CreateDirectory(referenceDirectory);
        _path = Path.Combine(referenceDirectory, "SourceHealth.json");
        _states = Load();
        SeedFromExistingReferences(referenceDirectory);
    }

    public SourceHealthTransition Success(string sourceType, string target)
    {
        lock (_gate)
        {
            string key = Key(sourceType, target);
            SourceState state = GetOrCreate(key);
            DateTimeOffset now = DateTimeOffset.Now;
            bool recovery = state.HasEverSucceeded && state.IsFailed && state.FailureEventRaised;
            string incident = state.IncidentId;

            state.HasEverSucceeded = true;
            state.IsFailed = false;
            state.FailureEventRaised = false;
            state.LastSuccess = now;
            state.LastError = string.Empty;
            state.IncidentId = string.Empty;
            Save();

            return recovery
                ? new SourceHealthTransition(SourceHealthTransitionType.Recovery, incident, now, string.Empty)
                : new SourceHealthTransition(SourceHealthTransitionType.None, string.Empty, now, string.Empty);
        }
    }

    public SourceHealthTransition Failure(string sourceType, string target, string error, bool requireDelivery = false)
    {
        lock (_gate)
        {
            string key = Key(sourceType, target);
            SourceState state = GetOrCreate(key);
            DateTimeOffset now = DateTimeOffset.Now;
            state.LastFailure = now;
            state.LastError = error ?? string.Empty;

            // Never alarm solely because a newly discovered source has never worked.
            if (!state.HasEverSucceeded)
            {
                state.IsFailed = true;
                Save();
                return new SourceHealthTransition(SourceHealthTransitionType.None, string.Empty, now, state.LastError);
            }

            // One alarm per outage incident; repeated failed polls are suppressed.
            if (state.IsFailed && state.FailureEventRaised)
            {
                Save();
                return new SourceHealthTransition(SourceHealthTransitionType.None, state.IncidentId, now, state.LastError);
            }

            state.IsFailed = true;
            if (requireDelivery && !string.IsNullOrEmpty(state.IncidentId) && state.IncidentStartedAt.HasValue)
            {
                Save();
                return new SourceHealthTransition(SourceHealthTransitionType.Failure,
                    state.IncidentId, state.IncidentStartedAt.Value, state.LastError);
            }
            state.FailureEventRaised = !requireDelivery;
            state.IncidentStartedAt = now;
            state.IncidentId = Guid.NewGuid().ToString("N")[..12];
            Save();
            return new SourceHealthTransition(SourceHealthTransitionType.Failure, state.IncidentId, now, state.LastError);
        }
    }

    public SourceHealthTransition? PendingFailure(string sourceType, string target)
    {
        lock (_gate)
        {
            if (!_states.TryGetValue(Key(sourceType, target), out var state) || !state.IsFailed ||
                state.FailureEventRaised || !state.IncidentStartedAt.HasValue || string.IsNullOrEmpty(state.IncidentId))
                return null;
            return new SourceHealthTransition(SourceHealthTransitionType.Failure,
                state.IncidentId, state.IncidentStartedAt.Value, state.LastError);
        }
    }

    public void AcknowledgeFailure(string sourceType, string target, string incident)
    {
        lock (_gate)
        {
            if (!_states.TryGetValue(Key(sourceType, target), out var state) ||
                !state.IsFailed || state.IncidentId != incident) return;
            state.FailureEventRaised = true;
            Save();
        }
    }

    private SourceState GetOrCreate(string key)
    {
        if (!_states.TryGetValue(key, out SourceState? state))
        {
            state = new SourceState();
            _states[key] = state;
        }
        return state;
    }

    private void SeedFromExistingReferences(string referenceDirectory)
    {
        bool changed = false;
        changed |= SeedFile(Path.Combine(referenceDirectory, "WindowsMetrics.csv"), 2, value => Key("WindowsWMI", value));
        changed |= SeedFile(Path.Combine(referenceDirectory, "VMwareMetrics.csv"), 2, value => Key("VMware", value));
        changed |= SeedFile(Path.Combine(referenceDirectory, "ServerHardwareMetrics.csv"), 2, value => Key("Redfish", value));
        if (changed) Save();
    }

    private bool SeedFile(string path, int identityIndex, Func<string, string> keyFactory)
    {
        if (!File.Exists(path)) return false;
        bool changed = false;
        try
        {
            foreach (string line in File.ReadLines(path).Skip(1))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                string[] fields = ParseCsvLine(line);
                if (fields.Length <= identityIndex || string.IsNullOrWhiteSpace(fields[identityIndex])) continue;
                string key = keyFactory(fields[identityIndex]);
                if (_states.ContainsKey(key)) continue;
                _states[key] = new SourceState { HasEverSucceeded = true, IsFailed = false };
                changed = true;
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "SourceHealth bootstrap reference okunamadi: {Path}", path);
        }
        return changed;
    }

    private static string[] ParseCsvLine(string line)
    {
        var fields = new List<string>();
        var current = new System.Text.StringBuilder();
        bool inQuotes = false;
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (c == '"')
            {
                if (inQuotes && i + 1 < line.Length && line[i + 1] == '"') { current.Append('"'); i++; }
                else inQuotes = !inQuotes;
            }
            else if (c == ',' && !inQuotes) { fields.Add(current.ToString()); current.Clear(); }
            else current.Append(c);
        }
        fields.Add(current.ToString());
        return fields.ToArray();
    }

    private Dictionary<string, SourceState> Load()
    {
        try
        {
            if (!File.Exists(_path)) return new(StringComparer.OrdinalIgnoreCase);
            string json = File.ReadAllText(_path);
            return JsonSerializer.Deserialize<Dictionary<string, SourceState>>(json) is { } loaded
                ? new Dictionary<string, SourceState>(loaded, StringComparer.OrdinalIgnoreCase)
                : new(StringComparer.OrdinalIgnoreCase);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "SourceHealth state okunamadi; yeni state ile devam ediliyor.");
            return new(StringComparer.OrdinalIgnoreCase);
        }
    }

    private void Save()
    {
        try
        {
            string temp = _path + ".tmp";
            File.WriteAllText(temp, JsonSerializer.Serialize(_states, new JsonSerializerOptions { WriteIndented = true }));
            File.Move(temp, _path, true);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "SourceHealth state kaydedilemedi.");
        }
    }

    private static string Key(string sourceType, string target) => $"{sourceType.Trim()}|{target.Trim()}";
}
