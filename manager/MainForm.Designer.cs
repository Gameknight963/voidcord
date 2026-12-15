namespace Voidcord.Manager;

partial class MainForm
{
    private System.ComponentModel.IContainer components = null;

    protected override void Dispose(bool disposing)
    {
        if (disposing && (components != null))
        {
            components.Dispose();
        }
        base.Dispose(disposing);
    }

    #region Windows Form Designer generated code

    private void InitializeComponent()
    {
        components = new System.ComponentModel.Container();
        tabControl = new TabControl();
        tabPlugins = new TabPage();
        splitPlugins = new SplitContainer();
        lvPlugins = new ListView();
        colPluginName = new ColumnHeader();
        colPluginVersion = new ColumnHeader();
        flpSettings = new FlowLayoutPanel();
        pnlPluginHeader = new Panel();
        lblPluginDesc = new Label();
        lblPluginStatus = new Label();
        lblPluginName = new Label();
        tabLog = new TabPage();
        txtLog = new TextBox();
        statusStrip = new StatusStrip();
        lblRuntimeStatus = new ToolStripStatusLabel();
        tmrDebounce = new System.Windows.Forms.Timer(components);
        tmrLiveness = new System.Windows.Forms.Timer(components);
        tabControl.SuspendLayout();
        tabPlugins.SuspendLayout();
        ((System.ComponentModel.ISupportInitialize)splitPlugins).BeginInit();
        splitPlugins.Panel1.SuspendLayout();
        splitPlugins.Panel2.SuspendLayout();
        splitPlugins.SuspendLayout();
        pnlPluginHeader.SuspendLayout();
        tabLog.SuspendLayout();
        statusStrip.SuspendLayout();
        SuspendLayout();
        // 
        // tabControl
        // 
        tabControl.Controls.Add(tabPlugins);
        tabControl.Controls.Add(tabLog);
        tabControl.Dock = DockStyle.Fill;
        tabControl.Location = new Point(14, 16);
        tabControl.Margin = new Padding(3, 4, 3, 4);
        tabControl.Name = "tabControl";
        tabControl.SelectedIndex = 0;
        tabControl.Size = new Size(874, 578);
        tabControl.TabIndex = 0;
        // 
        // tabPlugins
        // 
        tabPlugins.Controls.Add(splitPlugins);
        tabPlugins.Location = new Point(4, 29);
        tabPlugins.Margin = new Padding(3, 4, 3, 4);
        tabPlugins.Name = "tabPlugins";
        tabPlugins.Padding = new Padding(14, 16, 14, 16);
        tabPlugins.Size = new Size(866, 545);
        tabPlugins.TabIndex = 0;
        tabPlugins.Text = "Plugins";
        tabPlugins.UseVisualStyleBackColor = true;
        // 
        // splitPlugins
        // 
        splitPlugins.Dock = DockStyle.Fill;
        splitPlugins.FixedPanel = FixedPanel.Panel1;
        splitPlugins.Location = new Point(14, 16);
        splitPlugins.Margin = new Padding(3, 4, 3, 4);
        splitPlugins.Name = "splitPlugins";
        // 
        // splitPlugins.Panel1
        // 
        splitPlugins.Panel1.Controls.Add(lvPlugins);
        splitPlugins.Panel1MinSize = 160;
        // 
        // splitPlugins.Panel2
        // 
        splitPlugins.Panel2.Controls.Add(flpSettings);
        splitPlugins.Panel2.Controls.Add(pnlPluginHeader);
        splitPlugins.Panel2.Padding = new Padding(14, 0, 0, 0);
        splitPlugins.Panel2MinSize = 260;
        splitPlugins.Size = new Size(838, 513);
        splitPlugins.SplitterDistance = 240;
        splitPlugins.SplitterWidth = 5;
        splitPlugins.TabIndex = 0;
        // 
        // lvPlugins
        // 
        lvPlugins.CheckBoxes = true;
        lvPlugins.Columns.AddRange(new ColumnHeader[] { colPluginName, colPluginVersion });
        lvPlugins.Dock = DockStyle.Fill;
        lvPlugins.FullRowSelect = true;
        lvPlugins.HeaderStyle = ColumnHeaderStyle.Nonclickable;
        lvPlugins.Location = new Point(0, 0);
        lvPlugins.Margin = new Padding(3, 4, 3, 4);
        lvPlugins.MultiSelect = false;
        lvPlugins.Name = "lvPlugins";
        lvPlugins.Size = new Size(240, 513);
        lvPlugins.TabIndex = 0;
        lvPlugins.UseCompatibleStateImageBehavior = false;
        lvPlugins.View = View.Details;
        lvPlugins.ItemChecked += lvPlugins_ItemChecked;
        lvPlugins.SelectedIndexChanged += lvPlugins_SelectedIndexChanged;
        lvPlugins.Resize += lvPlugins_Resize;
        // 
        // colPluginName
        // 
        colPluginName.Text = "Plugin";
        colPluginName.Width = 140;
        // 
        // colPluginVersion
        // 
        colPluginVersion.Text = "Version";
        // 
        // flpSettings
        // 
        flpSettings.AutoScroll = true;
        flpSettings.Dock = DockStyle.Fill;
        flpSettings.FlowDirection = FlowDirection.TopDown;
        flpSettings.Location = new Point(14, 72);
        flpSettings.Margin = new Padding(3, 4, 3, 4);
        flpSettings.Name = "flpSettings";
        flpSettings.Padding = new Padding(0, 6, 0, 0);
        flpSettings.Size = new Size(579, 398);
        flpSettings.TabIndex = 1;
        flpSettings.WrapContents = false;
        // 
        // pnlPluginHeader
        // 
        pnlPluginHeader.Controls.Add(lblPluginStatus);
        pnlPluginHeader.Controls.Add(lblPluginDesc);
        pnlPluginHeader.Controls.Add(lblPluginName);
        pnlPluginHeader.AutoSize = true;
        pnlPluginHeader.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        pnlPluginHeader.Dock = DockStyle.Top;
        pnlPluginHeader.Padding = new Padding(0, 0, 0, 6);
        pnlPluginHeader.Location = new Point(14, 0);
        pnlPluginHeader.Margin = new Padding(3, 4, 3, 4);
        pnlPluginHeader.Name = "pnlPluginHeader";
        pnlPluginHeader.Size = new Size(579, 72);
        pnlPluginHeader.TabIndex = 0;
        // 
        // lblPluginStatus
        // 
        lblPluginStatus.AutoSize = true;
        lblPluginStatus.Location = new Point(0, 56);
        lblPluginStatus.Name = "lblPluginStatus";
        lblPluginStatus.Size = new Size(0, 20);
        lblPluginStatus.TabIndex = 3;
        lblPluginStatus.Visible = false;
        // 
        // lblPluginDesc
        // 
        lblPluginDesc.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        lblPluginDesc.AutoSize = true;
        lblPluginDesc.Location = new Point(0, 32);
        lblPluginDesc.Name = "lblPluginDesc";
        lblPluginDesc.Size = new Size(574, 45);
        lblPluginDesc.TabIndex = 2;
        lblPluginDesc.Text = "Select a plugin to view its details and settings.";
        // 
        // 
        // 
        // lblPluginName
        // 
        lblPluginName.AutoSize = true;
        lblPluginName.Font = new Font("Segoe UI", 12F);
        lblPluginName.Location = new Point(-2, 0);
        lblPluginName.Name = "lblPluginName";
        lblPluginName.Size = new Size(176, 28);
        lblPluginName.TabIndex = 0;
        lblPluginName.Text = "No plugin selected";
        lblPluginName.ForeColor = Color.FromArgb(0, 51, 153);
        // 
        // tabLog
        // 
        tabLog.Controls.Add(txtLog);
        tabLog.Location = new Point(4, 29);
        tabLog.Margin = new Padding(3, 4, 3, 4);
        tabLog.Name = "tabLog";
        tabLog.Padding = new Padding(14, 16, 14, 16);
        tabLog.Size = new Size(861, 520);
        tabLog.TabIndex = 1;
        tabLog.Text = "Log";
        tabLog.UseVisualStyleBackColor = true;
        // 
        // txtLog
        // 
        txtLog.Dock = DockStyle.Fill;
        txtLog.Font = new Font("Consolas", 9F);
        txtLog.Location = new Point(14, 16);
        txtLog.Margin = new Padding(3, 4, 3, 4);
        txtLog.Multiline = true;
        txtLog.Name = "txtLog";
        txtLog.ReadOnly = true;
        txtLog.ScrollBars = ScrollBars.Both;
        txtLog.Size = new Size(833, 488);
        txtLog.TabIndex = 0;
        txtLog.WordWrap = false;
        // 
        // statusStrip
        // 
        statusStrip.ImageScalingSize = new Size(20, 20);
        statusStrip.Items.AddRange(new ToolStripItem[] { lblRuntimeStatus });
        statusStrip.Location = new Point(14, 594);
        statusStrip.Name = "statusStrip";
        statusStrip.Padding = new Padding(1, 0, 16, 0);
        statusStrip.Size = new Size(874, 26);
        statusStrip.TabIndex = 1;
        statusStrip.Text = "statusStrip";
        // 
        // lblRuntimeStatus
        // 
        lblRuntimeStatus.Name = "lblRuntimeStatus";
        lblRuntimeStatus.Size = new Size(154, 20);
        lblRuntimeStatus.Text = "voidcord is not running";
        // 
        // tmrDebounce
        // 
        tmrDebounce.Interval = 200;
        tmrDebounce.Tick += tmrDebounce_Tick;
        // 
        // tmrLiveness
        // 
        tmrLiveness.Enabled = true;
        tmrLiveness.Interval = 2000;
        tmrLiveness.Tick += tmrLiveness_Tick;
        // 
        // MainForm
        // 
        AutoScaleDimensions = new SizeF(8F, 20F);
        AutoScaleMode = AutoScaleMode.Font;
        ClientSize = new Size(902, 636);
        Controls.Add(tabControl);
        Controls.Add(statusStrip);
        Margin = new Padding(3, 4, 3, 4);
        MinimumSize = new Size(683, 492);
        Name = "MainForm";
        Padding = new Padding(14, 16, 14, 16);
        StartPosition = FormStartPosition.CenterScreen;
        Text = "voidcord manager";
        Load += MainForm_Load;
        tabControl.ResumeLayout(false);
        tabPlugins.ResumeLayout(false);
        splitPlugins.Panel1.ResumeLayout(false);
        splitPlugins.Panel2.ResumeLayout(false);
        ((System.ComponentModel.ISupportInitialize)splitPlugins).EndInit();
        splitPlugins.ResumeLayout(false);
        pnlPluginHeader.ResumeLayout(false);
        pnlPluginHeader.PerformLayout();
        tabLog.ResumeLayout(false);
        tabLog.PerformLayout();
        statusStrip.ResumeLayout(false);
        statusStrip.PerformLayout();
        ResumeLayout(false);
        PerformLayout();
    }

    #endregion

    private System.Windows.Forms.TabControl tabControl = null!;
    private System.Windows.Forms.TabPage tabPlugins = null!;
    private System.Windows.Forms.SplitContainer splitPlugins = null!;
    private System.Windows.Forms.ListView lvPlugins = null!;
    private System.Windows.Forms.ColumnHeader colPluginName = null!;
    private System.Windows.Forms.ColumnHeader colPluginVersion = null!;
    private System.Windows.Forms.FlowLayoutPanel flpSettings = null!;
    private System.Windows.Forms.Panel pnlPluginHeader = null!;
    private System.Windows.Forms.Label lblPluginDesc = null!;
    private System.Windows.Forms.Label lblPluginStatus = null!;
    private System.Windows.Forms.Label lblPluginName = null!;
    private System.Windows.Forms.TabPage tabLog = null!;
    private System.Windows.Forms.TextBox txtLog = null!;
    private System.Windows.Forms.StatusStrip statusStrip = null!;
    private System.Windows.Forms.ToolStripStatusLabel lblRuntimeStatus = null!;
    private System.Windows.Forms.Timer tmrDebounce = null!;
    private System.Windows.Forms.Timer tmrLiveness = null!;
}
