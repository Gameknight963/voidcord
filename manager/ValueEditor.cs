using System.Buffers.Binary;
using System.Globalization;

namespace Voidcord.Manager;

public partial class MainForm
{
    private static bool ParseUnsigned(string text, out uint value)
    {
        bool hex = text.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
        return uint.TryParse(hex ? text.AsSpan(2) : text.AsSpan(),
            hex ? NumberStyles.AllowHexSpecifier : NumberStyles.None, CultureInfo.InvariantCulture, out value);
    }

    private static bool ParseRgba(string text, out uint rgba)
    {
        rgba = 0;
        if (text.StartsWith('#') && text.Length == 9)
            return uint.TryParse(text.AsSpan(1), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out rgba);
        if (!text.StartsWith("0x", StringComparison.OrdinalIgnoreCase) || !ParseUnsigned(text, out uint native))
            return false;
        rgba = BinaryPrimitives.ReverseEndianness(native);
        return true;
    }

    private Control CreateValueEditor(SettingSchema def, string current, Action<string> save)
    {
        FlowLayoutPanel panel = new()
        {
            AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = false, FlowDirection = FlowDirection.TopDown,
            Margin = new Padding(0, 0, 0, 6)
        };
        FlowLayoutPanel row = new() { AutoSize = true, WrapContents = false, Margin = Padding.Empty };
        Label hint = new() { AutoSize = true, Margin = Padding.Empty };
        panel.Controls.Add(row);
        panel.Controls.Add(hint);

        Control input;
        if (def.Type == "enum")
        {
            ComboBox list = new() { DropDownStyle = ComboBoxStyle.DropDown };
            list.Items.AddRange([.. def.Choices]);
            list.Width = Math.Max(220, def.Choices.Select((string s) => TextRenderer.MeasureText(s, Font).Width + 40)
                .DefaultIfEmpty().Max());
            input = list;
        }
        else
        {
            input = new TextBox { Width = 140 };
        }
        input.AccessibleName = def.Label;
        input.Margin = Padding.Empty;
        input.Text = current;
        row.Controls.Add(input);

        uint rgba = 0;
        bool updating = false;
        Button pick = new() { Text = "...", AccessibleName = "Choose RGB color", Size = new Size(40, input.Height) };
        NumericUpDown alpha = new() { Maximum = 255, Width = 70, AccessibleName = "Alpha" };
        if (def.Type == "rgba")
        {
            row.Controls.Add(pick);
            row.Controls.Add(new Label { Text = "Alpha", AutoSize = true, Anchor = AnchorStyles.Left });
            row.Controls.Add(alpha);
            pick.Click += (object? _, EventArgs _) =>
            {
                using ColorDialog dialog = new() { FullOpen = true, Color = pick.BackColor };
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                input.Text = $"#{dialog.Color.R:X2}{dialog.Color.G:X2}{dialog.Color.B:X2}{rgba & 255:X2}";
                Commit();
            };
            alpha.ValueChanged += (object? _, EventArgs _) =>
            {
                if (updating) return;
                input.Text = $"#{rgba >> 8:X6}{(byte)alpha.Value:X2}";
                Commit();
            };
        }

        bool UpdatePreview()
        {
            string text = input.Text;
            bool valid;
            if (def.Type == "rgba")
            {
                valid = ParseRgba(text, out uint parsed);
                if (valid)
                {
                    rgba = parsed;
                    updating = true;
                    alpha.Value = rgba & 255;
                    pick.BackColor = Color.FromArgb(255, (int)(rgba >> 24), (int)(rgba >> 16 & 255), (int)(rgba >> 8 & 255));
                    pick.ForeColor = pick.BackColor.GetBrightness() > 0.5 ? Color.Black : Color.White;
                    updating = false;
                }
                hint.Text = valid ? $"#{rgba:X8} (RGBA)     0x{BinaryPrimitives.ReverseEndianness(rgba):X8} (AABBGGRR)"
                                  : "Not saved. Enter #RRGGBBAA or 0xAABBGGRR.";
            }
            else
            {
                valid = def.Choices.Contains(text) || ParseUnsigned(text, out uint _);
                hint.Text = valid ? "" : "Not saved. Enter a 32-bit unsigned integer in decimal or hex.";
            }
            hint.ForeColor = valid ? SystemColors.GrayText : Color.Firebrick;
            hint.Visible = hint.Text.Length > 0;
            return valid;
        }

        void Commit()
        {
            if (current == input.Text || !UpdatePreview()) return;
            current = input.Text;
            save(current);
        }

        UpdatePreview();
        input.TextChanged += (object? _, EventArgs _) => UpdatePreview();
        input.Leave += (object? _, EventArgs _) => Commit();
        input.KeyDown += (object? _, KeyEventArgs e) =>
        {
            if (e.KeyCode == Keys.Enter) Commit();
        };
        if (input is ComboBox combo)
            combo.SelectedIndexChanged += (object? _, EventArgs _) => Commit();
        return panel;
    }
}
