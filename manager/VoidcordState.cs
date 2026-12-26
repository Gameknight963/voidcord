using System.Diagnostics;
using System.Reflection.PortableExecutable;
using System.Text;

namespace Voidcord.Manager;

internal sealed class SettingSchema
{
    public string Key { get; set; } = string.Empty;
    public string Type { get; set; } = "string";
    public string Label { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string DefaultValue { get; set; } = string.Empty;
    public long IntMin { get; set; }
    public long IntMax { get; set; }
    public List<string> Choices { get; } = [];
    public string? VisibleWhenKey { get; set; }
    public string? VisibleWhenValue { get; set; }
}

internal sealed class PluginEntry
{
    public string Id { get; init; } = string.Empty;
    public bool Enabled { get; set; } = true;
    public string Name { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string Status { get; set; } = "stopped";
    public bool CanUnload { get; set; }

    // Mirror the fixed UTF-8 fields in VoidcordPluginInfo. PEReader never runs DLL code.
    public static PluginEntry? ReadMetadata(string path)
    {
        const int recordSize = 64 + 64 + 32 + 256 + sizeof(uint);
        try
        {
            using FileStream file = new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using PEReader reader = new(file);
            if (reader.PEHeaders.CoffHeader.Machine != Machine.Amd64 || !reader.PEHeaders.IsDll)
                return null;

            PEMemoryBlock section = reader.GetSectionData(".vcinfo");
            if (section.Length < recordSize) return null;
            byte[] record = section.GetContent(0, recordSize).ToArray();

            string Field(int offset, int size)
            {
                int end = Array.IndexOf(record, (byte)0, offset, size);
                if (end < 0) throw new BadImageFormatException();
                return Encoding.UTF8.GetString(record, offset, end - offset);
            }

            string id = Field(0, 64);
            if (id.Length == 0 || id[0] == '.' || id[^1] == '.' ||
                id.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('_' or '-' or '.')))
                return null;

            string name = Field(64, 64);
            return new PluginEntry
            {
                Id = id.ToLowerInvariant(),
                Name = name.Length == 0 ? id : name,
                Version = Field(128, 32),
                Description = Field(160, 256),
                CanUnload = (BitConverter.ToUInt32(record, 416) & 1) != 0
            };
        }
        catch (Exception ex) when (ex is IOException or BadImageFormatException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}

internal sealed class VoidcordState
{
    public int Pid { get; set; }
    public bool IsRunning { get; set; }
    public string Build { get; set; } = string.Empty;
    public bool HttpHooked { get; set; }
    public int GatewayEvents { get; set; }
    public List<PluginEntry> Plugins { get; } = [];

    public static VoidcordState Load(string rootDir)
    {
        VoidcordState state = new();
        Dictionary<string, bool> enabledMap = LoadPluginsCfg(rootDir);
        Dictionary<string, PluginEntry> entries = new(StringComparer.OrdinalIgnoreCase);

        string pluginsDir = Path.Combine(rootDir, "plugins");
        if (Directory.Exists(pluginsDir))
        {
            foreach (string dllPath in Directory.EnumerateFiles(pluginsDir, "*.dll"))
            {
                PluginEntry? plugin = PluginEntry.ReadMetadata(dllPath);
                if (plugin != null && !entries.TryAdd(plugin.Id, plugin))
                    entries[plugin.Id].Status = "duplicate";
            }
        }

        string statePath = Path.Combine(rootDir, "voidcord.state");
        if (File.Exists(statePath))
        {
            foreach (string rawLine in ReadAllLinesShared(statePath))
            {
                string line = rawLine.Trim();
                if (line.Length == 0 || line[0] == '#')
                {
                    continue;
                }

                int eq = line.IndexOf('=');
                if (eq <= 0)
                {
                    continue;
                }

                string key = line[..eq];
                string val = line[(eq + 1)..];

                if (key == "pid" && int.TryParse(val, out int pid))
                {
                    state.Pid = pid;
                }
                else if (key == "build")
                {
                    state.Build = val;
                }
                else if (key == "http_hooked")
                {
                    state.HttpHooked = val == "1";
                }
                else if (key == "gateway_events" && int.TryParse(val, out int count))
                {
                    state.GatewayEvents = count;
                }
                else if (key.StartsWith("plugin.", StringComparison.Ordinal))
                {
                    string rest = key["plugin.".Length..];
                    int dot = rest.LastIndexOf('.');
                    if (dot <= 0)
                    {
                        continue;
                    }

                    if (rest[(dot + 1)..] == "status" &&
                        entries.TryGetValue(rest[..dot], out PluginEntry? entry) &&
                        entry.Status != "duplicate")
                    {
                        entry.Status = val;
                    }
                }
            }
        }

        state.IsRunning = IsProcessAlive(state.Pid);

        if (!state.IsRunning)
        {
            foreach (PluginEntry entry in entries.Values)
            {
                if (entry.Status != "duplicate") entry.Status = "stopped";
            }
        }

        foreach (PluginEntry entry in entries.Values.OrderBy(p => p.Id, StringComparer.OrdinalIgnoreCase))
        {
            entry.Enabled = enabledMap.GetValueOrDefault(entry.Id, true);
            state.Plugins.Add(entry);
        }

        return state;
    }

    public static Dictionary<string, bool> LoadPluginsCfg(string rootDir)
    {
        Dictionary<string, bool> map = new(StringComparer.OrdinalIgnoreCase);
        string cfgPath = Path.Combine(rootDir, "plugins.cfg");
        if (!File.Exists(cfgPath))
        {
            return map;
        }

        foreach (string rawLine in ReadAllLinesShared(cfgPath))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line[0] == '#')
            {
                continue;
            }

            int eq = line.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            string key = line[..eq];
            string val = line[(eq + 1)..];
            map[key] = val != "0" && !string.Equals(val, "false", StringComparison.OrdinalIgnoreCase);
        }

        return map;
    }

    public static void SavePluginsCfg(string rootDir, IEnumerable<PluginEntry> plugins)
    {
        string cfgPath = Path.Combine(rootDir, "plugins.cfg");
        Dictionary<string, bool> enabled = LoadPluginsCfg(rootDir);
        foreach (PluginEntry plugin in plugins)
            enabled[plugin.Id] = plugin.Enabled;

        IEnumerable<string> lines = enabled.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase)
            .Select(p => $"{p.Key}={(p.Value ? '1' : '0')}");
        File.WriteAllLines(cfgPath + ".tmp", lines);
        File.Move(cfgPath + ".tmp", cfgPath, overwrite: true);
    }

    public static List<SettingSchema> LoadPluginSchema(string rootDir, string id)
    {
        List<SettingSchema> list = [];
        string schemaPath = Path.Combine(rootDir, "data", id, "schema.cfg");
        if (!File.Exists(schemaPath))
        {
            return list;
        }

        Dictionary<string, SettingSchema> byKey = new(StringComparer.Ordinal);
        foreach (string rawLine in ReadAllLinesShared(schemaPath))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line[0] == '#' || !line.StartsWith("setting.", StringComparison.Ordinal))
            {
                continue;
            }

            int eq = line.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            string fullKey = line["setting.".Length..eq];
            string val = line[(eq + 1)..];
            int dot = fullKey.LastIndexOf('.');
            if (dot <= 0)
            {
                continue;
            }

            string settingKey = fullKey[..dot];
            string field = fullKey[(dot + 1)..];

            if (!byKey.TryGetValue(settingKey, out SettingSchema? schema))
            {
                schema = new SettingSchema { Key = settingKey, Label = settingKey };
                byKey[settingKey] = schema;
                list.Add(schema);
            }

            switch (field)
            {
                case "type":
                    schema.Type = val;
                    break;
                case "label":
                    schema.Label = val;
                    break;
                case "description":
                    schema.Description = val;
                    break;
                case "default":
                    schema.DefaultValue = val;
                    break;
                case "visibleWhen":
                    int separator = val.IndexOf('=');
                    if (separator > 0)
                    {
                        schema.VisibleWhenKey = val[..separator];
                        schema.VisibleWhenValue = val[(separator + 1)..];
                    }
                    break;
                case "min":
                    if (long.TryParse(val, out long minVal))
                    {
                        schema.IntMin = minVal;
                    }
                    break;
                case "max":
                    if (long.TryParse(val, out long maxVal))
                    {
                        schema.IntMax = maxVal;
                    }
                    break;
                case "choices":
                    schema.Choices.Clear();
                    if (val.Length > 0)
                    {
                        schema.Choices.AddRange(val.Split('|'));
                    }
                    break;
            }
        }

        return list;
    }

    public static Dictionary<string, string> LoadPluginSettings(string rootDir, string id)
    {
        Dictionary<string, string> map = new(StringComparer.Ordinal);
        string cfgPath = Path.Combine(rootDir, "data", id, "settings.cfg");
        if (!File.Exists(cfgPath))
        {
            return map;
        }

        foreach (string rawLine in ReadAllLinesShared(cfgPath))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line[0] == '#')
            {
                continue;
            }

            int eq = line.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            map[line[..eq]] = line[(eq + 1)..];
        }

        return map;
    }

    public static void SavePluginSetting(string rootDir, string id, string key, string value)
    {
        Dictionary<string, string> values = LoadPluginSettings(rootDir, id);
        values[key] = value;
        string dir = Path.Combine(rootDir, "data", id);
        Directory.CreateDirectory(dir);
        string tmpPath = Path.Combine(dir, "settings.cfg.tmp");
        string finalPath = Path.Combine(dir, "settings.cfg");

        List<string> lines = values
            .OrderBy(kv => kv.Key, StringComparer.Ordinal)
            .Select(kv => $"{kv.Key}={kv.Value}")
            .ToList();

        File.WriteAllLines(tmpPath, lines);
        File.Move(tmpPath, finalPath, overwrite: true);
    }

    public static string ReadLogText(string rootDir)
    {
        string logPath = Path.Combine(rootDir, "voidcord.log");
        if (!File.Exists(logPath))
        {
            return string.Empty;
        }

        using FileStream fs = new(logPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using StreamReader reader = new(fs);
        return reader.ReadToEnd();
    }

    private static string[] ReadAllLinesShared(string path)
    {
        using FileStream fs = new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using StreamReader reader = new(fs);
        List<string> lines = [];
        while (reader.ReadLine() is string line)
        {
            lines.Add(line);
        }
        return [.. lines];
    }

    private static bool IsProcessAlive(int pid)
    {
        if (pid <= 0)
        {
            return false;
        }

        try
        {
            using Process proc = Process.GetProcessById(pid);
            return !proc.HasExited;
        }
        catch
        {
            return false;
        }
    }
}
