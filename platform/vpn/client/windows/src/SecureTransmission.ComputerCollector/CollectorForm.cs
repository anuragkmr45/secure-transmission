using System.Drawing;
using System.Net.NetworkInformation;

namespace SecureTransmission.ComputerCollector;

internal sealed class CollectorForm : Form
{
    private readonly ComboBox adapterSelector = new();
    private readonly TextBox hostnameValue = ReadOnlyTextBox();
    private readonly TextBox ipAddressValue = ReadOnlyTextBox();
    private readonly TextBox macAddressValue = ReadOnlyTextBox();
    private readonly TextBox labelValue = new() { Dock = DockStyle.Fill, MaxLength = 100 };
    private readonly Button saveButton = new() { Text = "Save CSV", AutoSize = true };
    private readonly Label statusLabel = new() { AutoSize = true, ForeColor = Color.FromArgb(51, 65, 85) };
    private IReadOnlyList<ComputerNetworkDetails> detectedAdapters = [];

    public CollectorForm()
    {
        Text = "Secure Transmission — Computer Details";
        AccessibleName = "Secure Transmission computer details";
        StartPosition = FormStartPosition.CenterScreen;
        MinimumSize = new Size(640, 520);
        Size = new Size(720, 590);
        AutoScaleMode = AutoScaleMode.Dpi;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;

        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoScroll = true,
            ColumnCount = 1,
            RowCount = 7,
            Padding = new Padding(28),
        };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var title = new Label
        {
            Text = "Save this computer's details",
            AutoSize = true,
            Font = new Font(Font.FontFamily, 18, FontStyle.Bold),
            Margin = new Padding(0, 0, 0, 8),
        };
        var explanation = new Label
        {
            Text = "Review the detected Windows and physical network adapter details. This app makes no system changes and sends nothing over the network.",
            AutoSize = true,
            MaximumSize = new Size(640, 0),
            Margin = new Padding(0, 0, 0, 20),
        };
        var safety = new Label
        {
            Text = "Only the four values shown below are written to the CSV file.",
            AutoSize = true,
            ForeColor = Color.FromArgb(15, 118, 110),
            Margin = new Padding(0, 0, 0, 16),
        };

        adapterSelector.Dock = DockStyle.Fill;
        adapterSelector.DropDownStyle = ComboBoxStyle.DropDownList;
        adapterSelector.SelectedIndexChanged += HandleAdapterChanged;

        var fields = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            ColumnCount = 2,
            RowCount = 5,
            Margin = new Padding(0, 0, 0, 18),
        };
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 165));
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        AddField(fields, 0, "Network adapter", adapterSelector);
        AddField(fields, 1, "Computer name", hostnameValue);
        AddField(fields, 2, "IPv4 address", ipAddressValue);
        AddField(fields, 3, "MAC address", macAddressValue);
        AddField(fields, 4, "Optional label", labelValue);

        var actions = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            FlowDirection = FlowDirection.RightToLeft,
            WrapContents = false,
        };
        var refreshButton = new Button { Text = "Refresh", AutoSize = true };
        refreshButton.Click += (_, _) => LoadComputerDetails();
        saveButton.Click += HandleSave;
        actions.Controls.Add(saveButton);
        actions.Controls.Add(refreshButton);

        root.Controls.Add(title, 0, 0);
        root.Controls.Add(explanation, 0, 1);
        root.Controls.Add(safety, 0, 2);
        root.Controls.Add(fields, 0, 3);
        root.Controls.Add(statusLabel, 0, 4);
        root.Controls.Add(new Panel { Dock = DockStyle.Fill }, 0, 5);
        root.Controls.Add(actions, 0, 6);
        Controls.Add(root);

        AcceptButton = saveButton;
        Shown += (_, _) => LoadComputerDetails();
    }

    private static TextBox ReadOnlyTextBox() => new()
    {
        Dock = DockStyle.Fill,
        ReadOnly = true,
        BackColor = SystemColors.Window,
    };

    private static void AddField(
        TableLayoutPanel fields,
        int row,
        string label,
        Control control)
    {
        fields.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var fieldLabel = new Label
        {
            Text = label,
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 8, 12, 8),
        };
        control.Margin = new Padding(0, 5, 0, 5);
        control.AccessibleName = label;
        fields.Controls.Add(fieldLabel, 0, row);
        fields.Controls.Add(control, 1, row);
    }

    private void LoadComputerDetails()
    {
        saveButton.Enabled = false;
        adapterSelector.Items.Clear();
        detectedAdapters = [];
        ClearDisplayedDetails();
        statusLabel.Text = "Checking this computer…";

        try
        {
            detectedAdapters = ComputerDetailsDetector.Detect();
            if (detectedAdapters.Count == 0)
            {
                statusLabel.Text = "No active physical Ethernet or Wi-Fi adapter with an IPv4 gateway was found. Connect this computer to the LAN and select Refresh.";
                return;
            }

            adapterSelector.Items.AddRange(
                detectedAdapters.Select(details => details.DisplayName).ToArray());
            adapterSelector.SelectedIndex = 0;
            saveButton.Enabled = true;
            statusLabel.Text = detectedAdapters.Count == 1
                ? "Computer details are ready."
                : "More than one physical adapter is active. Select the adapter connected to the Secure Transmission LAN.";
        }
        catch (Exception exception) when (
            exception is InvalidOperationException or NetworkInformationException)
        {
            statusLabel.Text = string.Concat("Computer details could not be read. ", exception.Message);
        }
    }

    private void HandleAdapterChanged(object? sender, EventArgs eventArgs)
    {
        _ = sender;
        _ = eventArgs;
        if (adapterSelector.SelectedIndex < 0 ||
            adapterSelector.SelectedIndex >= detectedAdapters.Count)
        {
            ClearDisplayedDetails();
            return;
        }

        var selected = detectedAdapters[adapterSelector.SelectedIndex];
        hostnameValue.Text = selected.Hostname;
        ipAddressValue.Text = selected.Ipv4Address;
        macAddressValue.Text = selected.MacAddress;
    }

    private void HandleSave(object? sender, EventArgs eventArgs)
    {
        _ = sender;
        _ = eventArgs;
        if (adapterSelector.SelectedIndex < 0 ||
            adapterSelector.SelectedIndex >= detectedAdapters.Count)
        {
            return;
        }

        var selected = detectedAdapters[adapterSelector.SelectedIndex];
        using var dialog = new SaveFileDialog
        {
            AddExtension = true,
            CheckPathExists = true,
            DefaultExt = "csv",
            FileName = string.Concat("SecureTransmission-", SafeFileName(selected.Hostname), ".csv"),
            Filter = "CSV files (*.csv)|*.csv",
            InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            OverwritePrompt = true,
            RestoreDirectory = true,
            Title = "Save computer details",
        };
        if (dialog.ShowDialog(this) != DialogResult.OK)
        {
            return;
        }

        try
        {
            ComputerInventoryCsv.Save(dialog.FileName, selected, labelValue.Text);
            statusLabel.Text = string.Concat("CSV saved to ", dialog.FileName);
        }
        catch (Exception exception) when (
            exception is ArgumentException or IOException or UnauthorizedAccessException)
        {
            MessageBox.Show(
                this,
                exception.Message,
                "CSV could not be saved",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
        }
    }

    private void ClearDisplayedDetails()
    {
        hostnameValue.Clear();
        ipAddressValue.Clear();
        macAddressValue.Clear();
    }

    private static string SafeFileName(string value)
    {
        var invalidCharacters = Path.GetInvalidFileNameChars();
        var safeCharacters = value.Select(character =>
            invalidCharacters.Contains(character) ? '_' : character);
        var safe = string.Concat(safeCharacters).Trim();
        return safe.Length == 0 ? "computer" : safe;
    }
}
