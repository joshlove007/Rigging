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
            AppbarBackground = "#0f172a", // HomePort's --hp-navy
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
    public static string SystemDarkCss { get; } =
        "@media (prefers-color-scheme: dark) { :root { color-scheme: dark; " + PaletteVariables(Theme.PaletteDark) + "} }";

    /// <summary>The palette's main colours as <c>--mud-palette-*</c> CSS declarations.</summary>
    public static string PaletteVariables(Palette palette)
    {
        ArgumentNullException.ThrowIfNull(palette);
        (string Name, MudColor Value)[] colors =
        [
            ("primary", palette.Primary), ("primary-text", palette.PrimaryContrastText), ("secondary", palette.Secondary),
            ("tertiary", palette.Tertiary), ("background", palette.Background), ("background-gray", palette.BackgroundGray),
            ("surface", palette.Surface), ("appbar-background", palette.AppbarBackground), ("appbar-text", palette.AppbarText),
            ("drawer-background", palette.DrawerBackground), ("drawer-text", palette.DrawerText), ("drawer-icon", palette.DrawerIcon),
            ("text-primary", palette.TextPrimary), ("text-secondary", palette.TextSecondary), ("text-disabled", palette.TextDisabled),
            ("action-default", palette.ActionDefault), ("action-disabled", palette.ActionDisabled),
            ("lines-default", palette.LinesDefault), ("lines-inputs", palette.LinesInputs), ("divider", palette.Divider),
            ("table-lines", palette.TableLines), ("success", palette.Success), ("warning", palette.Warning), ("error", palette.Error),
            ("info", palette.Info),
        ];

        var css = new StringBuilder();
        foreach (var (name, value) in colors)
        {
            css.Append(CultureInfo.InvariantCulture, $"--mud-palette-{name}: {value}; ");
        }

        return css.Append(CultureInfo.InvariantCulture,
            $"--mud-palette-primary-rgb: {palette.Primary.ToString(MudColorOutputFormats.ColorElements)}; ").ToString();
    }
}