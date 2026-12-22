using System.Globalization;
using System.Text;
using MudBlazor;
using MudBlazor.Utilities;

namespace Rigging.Web.Components.Layout;

/// <summary>
/// The MudBlazor theme, from the suite's shared design tokens (HomePort <c>docs/branding/tokens.md</c>, version 1), so
/// Rigging looks like HomePort and SHIP. The same colours are CSS variables in wwwroot/app.css for the sign-in pages.
/// </summary>
internal static class RiggingTheme
{
    private static readonly string[] FontStack =
        ["\"Inter\"", "\"Segoe UI Variable Text\"", "\"Segoe UI\"", "system-ui", "-apple-system", "Roboto", "\"Helvetica Neue\"", "Arial", "sans-serif"];

    public static MudTheme Theme { get; } = new()
    {
        PaletteLight = new PaletteLight
        {
            Primary = "#1d4ed8",
            PrimaryContrastText = "#ffffff",
            Secondary = "#0f766e",
            Tertiary = "#7c3aed",
            AppbarBackground = "#ffffff",
            AppbarText = "#0f172a",
            Background = "#f6f8fb",
            Surface = "#ffffff",
            DrawerBackground = "#ffffff",
            DrawerText = "#0f172a",
            DrawerIcon = "#475569",
            TextPrimary = "#0f172a",
            TextSecondary = "#475569",
            LinesDefault = "#e2e8f0",
            LinesInputs = "#7b8794",
            Divider = "#e2e8f0",
            TableLines = "#e2e8f0",
            Success = "#15803d",
            SuccessDarken = "#166534",
            SuccessContrastText = "#ffffff",
            Warning = "#b45309",
            WarningDarken = "#92400e",
            WarningContrastText = "#ffffff",
            Error = "#b91c1c",
            ErrorDarken = "#991b1b",
            ErrorContrastText = "#ffffff",
            Info = "#1d4ed8",
            InfoDarken = "#1e40af",
            InfoContrastText = "#ffffff",
        },
        PaletteDark = new PaletteDark
        {
            Primary = "#60a5fa",
            PrimaryContrastText = "#0f172a",
            Secondary = "#2dd4bf",
            Tertiary = "#a78bfa",
            AppbarBackground = "#0b1220",
            AppbarText = "#e2e8f0",
            Background = "#0b1220",
            Surface = "#111a2e",
            DrawerBackground = "#111a2e",
            DrawerText = "#e2e8f0",
            DrawerIcon = "#94a3b8",
            TextPrimary = "#e2e8f0",
            TextSecondary = "#94a3b8",
            LinesDefault = "#1e293b",
            LinesInputs = "#64748b",
            Divider = "#1e293b",
            TableLines = "#1e293b",
            Success = "#4ade80",
            SuccessDarken = "#86efac",
            SuccessContrastText = "#0f172a",
            Warning = "#fbbf24",
            WarningDarken = "#fcd34d",
            WarningContrastText = "#0f172a",
            Error = "#fca5a5",
            ErrorDarken = "#fecaca",
            ErrorContrastText = "#0f172a",
            Info = "#93c5fd",
            InfoDarken = "#bfdbfe",
            InfoContrastText = "#0f172a",
        },
        LayoutProperties = new LayoutProperties
        {
            DefaultBorderRadius = "12px",
            AppbarHeight = "64px",
            DrawerWidthLeft = "240px",
        },
        Typography = new Typography
        {
            Default = new DefaultTypography { FontFamily = FontStack },
            H4 = new H4Typography { FontFamily = FontStack, FontSize = "1.5rem", FontWeight = "650", LetterSpacing = "-.01em", LineHeight = "1.25" },
            H5 = new H5Typography { FontFamily = FontStack, FontSize = "1.25rem", FontWeight = "600" },
            H6 = new H6Typography { FontFamily = FontStack, FontSize = "1.125rem", FontWeight = "600" },
            Button = new ButtonTypography { FontFamily = FontStack, FontWeight = "600", TextTransform = "none" },
        },
    };

    /// <summary>
    /// The dark colours under <c>prefers-color-scheme: dark</c>. While a page is prerendered the server can't know the
    /// system setting, so this keeps the first paint right until the live connection has asked.
    /// </summary>
    public static string SystemDarkCss { get; } = BuildSystemDarkCss(Theme.PaletteDark);

    private static string BuildSystemDarkCss(Palette dark)
    {
        (string Name, MudColor Value)[] colors =
        [
            ("primary", dark.Primary), ("primary-text", dark.PrimaryContrastText), ("secondary", dark.Secondary),
            ("tertiary", dark.Tertiary), ("background", dark.Background), ("background-gray", dark.BackgroundGray),
            ("surface", dark.Surface), ("appbar-background", dark.AppbarBackground), ("appbar-text", dark.AppbarText),
            ("drawer-background", dark.DrawerBackground), ("drawer-text", dark.DrawerText), ("drawer-icon", dark.DrawerIcon),
            ("text-primary", dark.TextPrimary), ("text-secondary", dark.TextSecondary), ("text-disabled", dark.TextDisabled),
            ("action-default", dark.ActionDefault), ("action-disabled", dark.ActionDisabled),
            ("lines-default", dark.LinesDefault), ("lines-inputs", dark.LinesInputs), ("divider", dark.Divider),
            ("table-lines", dark.TableLines), ("success", dark.Success), ("warning", dark.Warning), ("error", dark.Error),
            ("info", dark.Info),
        ];

        var css = new StringBuilder("@media (prefers-color-scheme: dark) { :root { color-scheme: dark; ");
        foreach (var (name, value) in colors)
        {
            css.Append(CultureInfo.InvariantCulture, $"--mud-palette-{name}: {value}; ");
        }

        css.Append(CultureInfo.InvariantCulture,
            $"--mud-palette-primary-rgb: {dark.Primary.ToString(MudColorOutputFormats.ColorElements)}; ");
        return css.Append("} }").ToString();
    }
}
