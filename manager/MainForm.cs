using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Voidcord.Manager;

public partial class MainForm : Form
{
    private readonly string rootDir_;
    private FileSystemWatcher? watcher_;
    private VoidcordState currentState_ = new();
    private bool updatingList_;
    private bool lastRunningState_;
    private bool stateRefreshPending_;
    private string? selectedId_;

    [LibraryImport("uxtheme.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int SetWindowTheme(nint hwnd, string? pszSubAppName, string? pszSubIdList);

    public MainForm()
    {
        InitializeComponent();
        rootDir_ = AppContext.BaseDirectory;
        SetWindowTheme(lvPlugins.Handle, "Explorer", null);
    }

    private void MainForm_Load(object? sender, EventArgs e)
    {
        RefreshAll();
        StartWatcher();
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        watcher_?.Dispose();
        base.OnFormClosed(e);
    }

    private void StartWatcher()
    {
        watcher_ = new FileSystemWatcher(rootDir_)
        {
            NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.FileName | NotifyFilters.Size,
            IncludeSubdirectories = true,
            EnableRaisingEvents = true
        };

        watcher_.Changed += OnWatchedFileChanged;
        watcher_.Created += OnWatchedFileChanged;
        watcher_.Deleted += OnWatchedFileChanged;
        watcher_.Renamed += OnWatchedFileChanged;
    }

    private void OnWatchedFileChanged(object sender, FileSystemEventArgs e)
    {
        string fileName = Path.GetFileName(e.Name ?? string.Empty);
        bool pluginDll = fileName.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) &&
            string.Equals(Path.GetDirectoryName(e.FullPath), Path.Combine(rootDir_, "plugins"), StringComparison.OrdinalIgnoreCase);
        if (!pluginDll && !fileName.Equals("voidcord.state", StringComparison.OrdinalIgnoreCase) &&
            !fileName.Equals("plugins.cfg", StringComparison.OrdinalIgnoreCase) &&
            !fileName.Equals("voidcord.log", StringComparison.OrdinalIgnoreCase) &&
            !fileName.Equals("schema.cfg", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (IsDisposed || !IsHandleCreated)
        {
            return;
        }

        BeginInvoke(() =>
        {
            // A live plugin can log each adjustment. Rebuilding the editors
            // for log-only events would drop focus during the next edit.
            stateRefreshPending_ |= !fileName.Equals("voidcord.log", StringComparison.OrdinalIgnoreCase);
            tmrDebounce.Stop();
            tmrDebounce.Start();
        });
    }

    private void tmrDebounce_Tick(object? sender, EventArgs e)
    {
        tmrDebounce.Stop();
        if (stateRefreshPending_)
        {
            stateRefreshPending_ = false;
            RefreshState();
        }
        RefreshLog();
    }

    private void tmrLiveness_Tick(object? sender, EventArgs e)
    {
        bool runningNow = currentState_.Pid > 0 && IsPidAlive(currentState_.Pid);
        if (runningNow != lastRunningState_)
        {
            RefreshState();
        }
    }

    private void RefreshAll()
    {
        RefreshState();
        RefreshLog();
    }

    private void RefreshState()
    {
        currentState_ = VoidcordState.Load(rootDir_);
        lastRunningState_ = currentState_.IsRunning;

        bool anyPendingRestart = currentState_.IsRunning &&
            currentState_.Plugins.Any(p => p.Status == "pending_restart");

        lblRuntimeStatus.Text = !currentState_.IsRunning
            ? "voidcord is not running"
            : anyPendingRestart
                ? $"voidcord is running (PID {currentState_.Pid}), but some changes require a restart"
                : $"voidcord is running (PID {currentState_.Pid})";
        Text = anyPendingRestart ? "![Restart required] voidcord manager" : "voidcord manager";

        updatingList_ = true;
        try
        {
            bool sameList = lvPlugins.Items.Count == currentState_.Plugins.Count;
            for (int i = 0; sameList && i < currentState_.Plugins.Count; i++)
            {
                if (lvPlugins.Items[i].Tag is not PluginEntry existing ||
                    !existing.Id.Equals(currentState_.Plugins[i].Id, StringComparison.OrdinalIgnoreCase))
                {
                    sameList = false;
                }
            }

            lvPlugins.BeginUpdate();
            if (sameList)
            {
                for (int i = 0; i < currentState_.Plugins.Count; i++)
                {
                    PluginEntry plugin = currentState_.Plugins[i];
                    ListViewItem item = lvPlugins.Items[i];
                    if (item.Text != plugin.Name)
                    {
                        item.Text = plugin.Name;
                    }
                    if (item.SubItems.Count > 1 && item.SubItems[1].Text != plugin.Version)
                    {
                        item.SubItems[1].Text = plugin.Version;
                    }
                    if (item.Checked != plugin.Enabled)
                    {
                        item.Checked = plugin.Enabled;
                    }
                    item.Tag = plugin;
                }
            }
            else
            {
                lvPlugins.Items.Clear();

                ListViewItem? itemToSelect = null;
                foreach (PluginEntry plugin in currentState_.Plugins)
                {
                    ListViewItem item = new(plugin.Name)
                    {
                        Checked = plugin.Enabled,
                        Tag = plugin
                    };
                    item.SubItems.Add(plugin.Version);
                    lvPlugins.Items.Add(item);

                    if (selectedId_ != null &&
                        plugin.Id.Equals(selectedId_, StringComparison.OrdinalIgnoreCase))
                    {
                        itemToSelect = item;
                    }
                }

                if (itemToSelect == null && lvPlugins.Items.Count > 0)
                {
                    itemToSelect = lvPlugins.Items[0];
                }

                if (itemToSelect != null)
                {
                    itemToSelect.Selected = true;
                    itemToSelect.Focused = true;
                }
            }
            lvPlugins.EndUpdate();
        }
        finally
        {
            updatingList_ = false;
        }

        UpdateDetailsPane();
    }

    private void UpdateDetailsPane()
    {
        if (lvPlugins.SelectedItems.Count == 0 || lvPlugins.SelectedItems[0].Tag is not PluginEntry plugin)
        {
            selectedId_ = null;
            lblPluginName.Text = "No plugin selected";
            lblPluginDesc.Text = "Select a plugin to view its details and settings.";
            lblPluginStatus.Visible = false;
            flpSettings.Controls.Clear();
            return;
        }

        selectedId_ = plugin.Id;
        lblPluginName.Text = plugin.Name;

        lblPluginDesc.Text = string.IsNullOrEmpty(plugin.Description)
            ? "No description provided."
            : plugin.Description;

        if (plugin.Status == "pending_restart")
        {
            lblPluginStatus.Text = "Restart voidcord to apply changes.";
            lblPluginStatus.ForeColor = Color.DarkGoldenrod;
            lblPluginStatus.Visible = true;
        }
        else if (plugin.Status is "failed" or "duplicate")
        {
            lblPluginStatus.Text = plugin.Status == "duplicate"
                ? $"Duplicate plugin ID '{plugin.Id}'."
                : "Failed to load.";
            lblPluginStatus.ForeColor = Color.Firebrick;
            lblPluginStatus.Visible = true;
        }
        else
        {
            lblPluginStatus.Visible = false;
        }

        RebuildSettingsPanel(plugin);
    }

    private void RebuildSettingsPanel(PluginEntry plugin)
    {
        flpSettings.SuspendLayout();
        flpSettings.Controls.Clear();

        List<SettingSchema> schema = VoidcordState.LoadPluginSchema(rootDir_, plugin.Id);
        if (schema.Count == 0)
        {
            Label empty = new()
            {
                AutoSize = true,
                ForeColor = SystemColors.GrayText,
                Text = "This plugin has no configurable settings.",
                Margin = Padding.Empty
            };
            flpSettings.Controls.Add(empty);
            flpSettings.ResumeLayout();
            return;
        }

        Dictionary<string, string> values = VoidcordState.LoadPluginSettings(rootDir_, plugin.Id);

        List<(SettingSchema Definition, Control Control)> conditional = new();
        void UpdateVisibility()
        {
            flpSettings.SuspendLayout();
            foreach ((SettingSchema def, Control control) in conditional)
            {
                control.Visible = values.GetValueOrDefault(def.VisibleWhenKey!) == def.VisibleWhenValue;
            }
            flpSettings.ResumeLayout();
        }

        foreach (SettingSchema def in schema)
        {
            values.TryAdd(def.Key, def.DefaultValue);
            int start = flpSettings.Controls.Count;
            AddSettingControl(plugin.Id, def, values[def.Key], values, UpdateVisibility);
            if (def.VisibleWhenKey != null)
            {
                for (int i = start; i < flpSettings.Controls.Count; ++i)
                    conditional.Add((def, flpSettings.Controls[i]));
            }
        }

        UpdateVisibility();
        flpSettings.ResumeLayout();
    }

    private void AddSettingControl(
        string id,
        SettingSchema def,
        string currentVal,
        Dictionary<string, string> values,
        Action updateVisibility)
    {
        if (def.Type == "bool")
        {
            bool isChecked = currentVal != "0" && !string.Equals(currentVal, "false", StringComparison.OrdinalIgnoreCase);
            CheckBox cb = new()
            {
                AutoSize = true,
                Text = def.Label,
                Checked = isChecked,
                Margin = new Padding(0, 2, 0, string.IsNullOrEmpty(def.Description) ? 8 : 2)
            };
            cb.CheckedChanged += (_, _) =>
            {
                values[def.Key] = cb.Checked ? "1" : "0";
                VoidcordState.SavePluginSetting(rootDir_, id, def.Key, values[def.Key]);
            };
            flpSettings.Controls.Add(cb);

            if (!string.IsNullOrEmpty(def.Description))
            {
                Label desc = new()
                {
                    AutoSize = true,
                    ForeColor = SystemColors.GrayText,
                    Text = def.Description,
                    Margin = new Padding(18, 0, 0, 10)
                };
                flpSettings.Controls.Add(desc);
            }
            return;
        }

        Label lbl = new()
        {
            AutoSize = true,
            Text = def.Label,
            Margin = new Padding(0, 4, 0, 3)
        };
        flpSettings.Controls.Add(lbl);

        if (def.Type is "enum" or "uint32" or "rgba")
        {
            flpSettings.Controls.Add(CreateValueEditor(def, currentVal, (string value) =>
            {
                values[def.Key] = value;
                VoidcordState.SavePluginSetting(rootDir_, id, def.Key, values[def.Key]);
            }));
        }
        else if (def.Type == "int")
        {
            decimal min = (def.IntMin != 0 || def.IntMax != 0) ? def.IntMin : decimal.MinValue;
            decimal max = (def.IntMin != 0 || def.IntMax != 0) ? def.IntMax : decimal.MaxValue;
            decimal parsed = long.TryParse(currentVal, out long v) ? v : 0;
            parsed = Math.Clamp(parsed, min, max);

            NumericUpDown nud = new()
            {
                Minimum = min,
                Maximum = max,
                Value = parsed,
                Width = 140,
                Margin = new Padding(0, 0, 0, string.IsNullOrEmpty(def.Description) ? 8 : 2)
            };
            nud.ValueChanged += (_, _) =>
            {
                values[def.Key] = ((long)nud.Value).ToString();
                VoidcordState.SavePluginSetting(rootDir_, id, def.Key, values[def.Key]);
            };
            flpSettings.Controls.Add(nud);
        }
        else if (def.Type == "choice" && def.Choices.Count > 0)
        {
            ComboBox combo = new()
            {
                DropDownStyle = ComboBoxStyle.DropDownList,
                Width = Math.Max(220, def.Choices.Max((string s) => TextRenderer.MeasureText(s, Font).Width) + 40),
                Margin = new Padding(0, 0, 0, string.IsNullOrEmpty(def.Description) ? 8 : 2)
            };
            combo.Items.AddRange([.. def.Choices]);
            int idx = def.Choices.IndexOf(currentVal);
            combo.SelectedIndex = idx >= 0 ? idx : 0;
            combo.SelectedIndexChanged += (_, _) =>
            {
                if (combo.SelectedItem is string chosen)
                {
                    values[def.Key] = chosen;
                    VoidcordState.SavePluginSetting(rootDir_, id, def.Key, values[def.Key]);
                    updateVisibility();
                }
            };
            flpSettings.Controls.Add(combo);
        }
        else
        {
            TextBox tb = new()
            {
                Text = currentVal,
                Width = 280,
                Margin = new Padding(0, 0, 0, string.IsNullOrEmpty(def.Description) ? 8 : 2)
            };
            tb.Leave += (_, _) =>
            {
                values[def.Key] = tb.Text;
                VoidcordState.SavePluginSetting(rootDir_, id, def.Key, values[def.Key]);
            };
            flpSettings.Controls.Add(tb);
        }

        if (!string.IsNullOrEmpty(def.Description))
        {
            Label desc = new()
            {
                AutoSize = true,
                ForeColor = SystemColors.GrayText,
                Text = def.Description,
                MaximumSize = new Size(460, 0),
                Margin = new Padding(0, 0, 0, 10)
            };
            flpSettings.Controls.Add(desc);
        }
    }

    private void RefreshLog()
    {
        string text = VoidcordState.ReadLogText(rootDir_);
        if (txtLog.Text != text)
        {
            txtLog.Text = text;
            txtLog.SelectionStart = txtLog.TextLength;
            txtLog.ScrollToCaret();
        }
    }

    private void lvPlugins_SelectedIndexChanged(object? sender, EventArgs e)
    {
        if (!updatingList_)
        {
            UpdateDetailsPane();
        }
    }

    private void lvPlugins_ItemChecked(object? sender, ItemCheckedEventArgs e)
    {
        if (updatingList_ || e.Item.Tag is not PluginEntry plugin)
        {
            return;
        }

        bool newValue = e.Item.Checked;
        if (plugin.Enabled == newValue)
        {
            return;
        }

        plugin.Enabled = newValue;
        VoidcordState.SavePluginsCfg(rootDir_, currentState_.Plugins);

        if (currentState_.IsRunning && !newValue && !plugin.CanUnload)
        {
            MessageBox.Show(
                this,
                $"{plugin.Name} cannot be unloaded while voidcord is running. Restart voidcord for this change to take effect.",
                "Restart Required",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
        }
    }

    private void lvPlugins_Resize(object? sender, EventArgs e)
    {
        if (lvPlugins.Columns.Count >= 2)
        {
            int versionWidth = lvPlugins.Columns[1].Width;
            lvPlugins.Columns[0].Width = Math.Max(80, lvPlugins.ClientSize.Width - versionWidth - 4);
        }
    }

    private static string FormatStatus(string status) => status switch
    {
        "loaded" => "Loaded",
        "disabled" => "Disabled",
        "unloaded" => "Unloaded",
        "pending_restart" => "Pending restart",
        "failed" => "Failed",
        "stopped" => "Stopped",
        _ => status
    };

    private static bool IsPidAlive(int pid)
    {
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
