using System.IO;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using ClaudeGuard.Tray.Models;
using ClaudeGuard.Tray.Services;
using Xunit;

namespace ClaudeGuard.Tray.Tests;

/// <summary>
/// The tray icon (v0.3.3: the earlier 16 px plain dot was easy to miss). Checks that every
/// state is drawn at every notification-area size, has a transparent outside and an opaque
/// body, and that the states differ in shape, not only in color. When
/// CLAUDEGUARD_ICON_PREVIEW names a folder, it also writes preview sheets there (CI uploads them).
/// </summary>
public class TrayIconTests
{
    private static readonly TrayState[] States =
    [
        TrayState.Protected, TrayState.Connecting, TrayState.LockdownActive,
        TrayState.Fault, TrayState.Observing, TrayState.ServiceUnavailable,
    ];

    public static TheoryData<TrayState, int> StatesAndSizes()
    {
        var data = new TheoryData<TrayState, int>();
        foreach (var state in States)
        {
            foreach (var size in new[] { 16, 20, 24, 32 })
            {
                data.Add(state, size);
            }
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(StatesAndSizes))]
    public void Icon_is_drawn_at_the_requested_size_with_transparent_corners_and_a_solid_body(TrayState state, int size)
    {
        using var icon = TrayIconFactory.CreateStatusIcon(state, size);
        Assert.Equal(new Size(size, size), icon.Size);

        using var bitmap = TrayIconFactory.RenderStatusBitmap(state, size);
        Assert.Equal(0, bitmap.GetPixel(0, size - 1).A);           // bottom corners are outside the shield
        Assert.Equal(0, bitmap.GetPixel(size - 1, size - 1).A);

        // Most of the 16x16 grid is covered: the icon is a shape, not a small dot.
        var opaque = 0;
        for (var y = 0; y < size; y++)
        {
            for (var x = 0; x < size; x++)
            {
                if (bitmap.GetPixel(x, y).A > 200)
                {
                    opaque++;
                }
            }
        }

        Assert.True(opaque > size * size * 0.5, $"only {opaque} of {size * size} pixels are opaque");
    }

    [Theory]
    [InlineData(16)]
    [InlineData(32)]
    public void States_differ_in_shape_not_only_in_color(int size)
    {
        // The glyph mask: pixels close to the glyph color (white, or dark on yellow).
        var masks = States.ToDictionary(s => s, s => GlyphMask(s, size));
        foreach (var a in States)
        {
            Assert.True(masks[a].Count(b => b) >= size * 3 / 4, $"{a}: glyph too small at {size} px ({masks[a].Count(b => b)} pixels)");
            foreach (var b in States.Where(b => b != a))
            {
                var differing = masks[a].Zip(masks[b]).Count(p => p.First != p.Second);
                Assert.True(differing >= size / 2, $"{a} and {b} glyphs differ in only {differing} pixels at {size} px");
            }
        }
    }

    [Fact]
    public void System_tray_size_is_in_range()
    {
        Assert.InRange(TrayIconFactory.SystemTraySize(), 16, 64);
    }

    [Fact]
    public void Writes_preview_sheets_when_asked()
    {
        var dir = Environment.GetEnvironmentVariable("CLAUDEGUARD_ICON_PREVIEW");
        if (string.IsNullOrEmpty(dir))
        {
            return;
        }

        Directory.CreateDirectory(dir);
        foreach (var size in new[] { 16, 32 })
        {
            foreach (var state in States)
            {
                using var bmp = TrayIconFactory.RenderStatusBitmap(state, size);
                bmp.Save(Path.Combine(dir, $"tray-{state}-{size}px.png"), ImageFormat.Png);
            }
        }

        // Each state on a light and a dark taskbar, at 16 and 32 px: actual size, then 6x enlarged.
        WriteSheet(Path.Combine(dir, "tray-icons-actual-size.png"), 1);
        WriteSheet(Path.Combine(dir, "tray-icons-enlarged-6x.png"), 6);
    }

    private static void WriteSheet(string file, int zoom)
    {
        var light = Color.FromArgb(243, 243, 243);
        var dark = Color.FromArgb(32, 32, 32);
        var columns = new (int Size, Color Back, string Label)[]
        {
            (16, light, "16 px light"), (16, dark, "16 px dark"), (32, light, "32 px light"), (32, dark, "32 px dark"),
        };
        var labelWidth = 150;
        var cell = Math.Max(32 * zoom + 16, 110);
        var header = 24;
        using var sheet = new Bitmap(labelWidth + cell * columns.Length, header + cell * States.Length, PixelFormat.Format32bppArgb);
        using var g = Graphics.FromImage(sheet);
        g.Clear(Color.White);
        g.InterpolationMode = InterpolationMode.NearestNeighbor;
        g.PixelOffsetMode = PixelOffsetMode.Half;
        using var font = new Font("Segoe UI", 9f);
        for (var c = 0; c < columns.Length; c++)
        {
            g.DrawString(columns[c].Label, font, Brushes.Black, labelWidth + c * cell + 4, 4);
        }

        for (var r = 0; r < States.Length; r++)
        {
            var y = header + r * cell;
            g.DrawString(States[r].ToString(), font, Brushes.Black, 4, y + cell / 2 - 8);
            for (var c = 0; c < columns.Length; c++)
            {
                var x = labelWidth + c * cell;
                using (var back = new SolidBrush(columns[c].Back))
                {
                    g.FillRectangle(back, x, y, cell, cell);
                }

                using var icon = TrayIconFactory.RenderStatusBitmap(States[r], columns[c].Size);
                var drawn = columns[c].Size * zoom;
                g.DrawImage(icon, new Rectangle(x + (cell - drawn) / 2, y + (cell - drawn) / 2, drawn, drawn));
            }
        }

        sheet.Save(file, ImageFormat.Png);
    }

    private static bool[] GlyphMask(TrayState state, int size)
    {
        using var bmp = TrayIconFactory.RenderStatusBitmap(state, size);
        var mask = new bool[size * size];
        for (var y = 0; y < size; y++)
        {
            for (var x = 0; x < size; x++)
            {
                var p = bmp.GetPixel(x, y);
                var white = p.A > 200 && Math.Min(p.R, Math.Min(p.G, p.B)) > 170;
                var darkOnYellow = state == TrayState.Connecting && p.A > 200 && p.R < 110 && p.G < 110 && x > 1 && x < size - 2 && y > 2 && y < size - 3;
                mask[y * size + x] = white || darkOnYellow;
            }
        }

        return mask;
    }
}
