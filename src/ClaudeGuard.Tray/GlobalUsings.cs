// UseWPF and UseWindowsForms both being enabled (needed for NotifyIcon) means several
// common control names exist in both System.Windows.Controls and System.Windows.Forms.
// This project uses WPF for every window and WinForms only for the tray icon/menu
// (see App.xaml.cs), so resolve the ambiguity project-wide in favor of WPF.
global using Button = System.Windows.Controls.Button;
global using TextBox = System.Windows.Controls.TextBox;
global using ComboBox = System.Windows.Controls.ComboBox;
global using CheckBox = System.Windows.Controls.CheckBox;
global using ListBox = System.Windows.Controls.ListBox;
global using ListBoxItem = System.Windows.Controls.ListBoxItem;
global using Orientation = System.Windows.Controls.Orientation;
// .NET 10 WinForms brought back the legacy System.Windows.Forms.DataGrid type.
global using DataGrid = System.Windows.Controls.DataGrid;

// UseWPF/UseWindowsForms replace the SDK's normal ImplicitUsings set (the generic
// console-app one that includes System.IO) with a UI-focused one - restore System.IO
// explicitly since every window/service in this project reads or writes files.
global using System.IO;
