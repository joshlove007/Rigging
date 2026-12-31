using System.Globalization;
using System.Text;
using MudBlazor;
using MudBlazor.Utilities;
using OwnWaters.UI.Theme;

namespace Rigging.Web.Components.Layout;

/// <summary>
/// Rigging's MudBlazor theme: the suite's colours and font from the shared library (<see cref="OwnWatersTheme"/>), with
/// Rigging's own type sizes and side menu width. The same colours are CSS variables in the library's ownwaters.css.
/// </summary>
internal static class RiggingTheme
{
    /// <summary>The light or dark choice (the library's <see cref="ThemeChoice"/>); no cookie follows the system.</summary>
    public const string ThemeCookie = "rigging_theme";

    private static readonly MudTheme Shared = OwnWatersTheme.Theme;
    private static readonly string[] FontStack = Shared.Typography.Default.FontFamily!;

    public static MudTheme Theme { get; } = new()
    {
        PaletteLight = Shared.PaletteLight,
        PaletteDark = Shared.PaletteDark,
        LayoutProperties = new LayoutProperties
        {
            DefaultBorderRadius = Shared.LayoutProperties.DefaultBorderRadius,
            AppbarHeight = Shared.LayoutProperties.AppbarHeight,
            DrawerWidthLeft = "240px",
        },
        ZIndex = Shared.ZIndex,
        // The shared tokens' sizes, on the levels Rigging's pages use: h4 the page title, h6 a card's.
        Typography = new Typography
        {
            Default = new DefaultTypography { FontFamily = FontStack },
            H4 = new H4Typography { FontFamily = FontStack, FontSize = "1.5rem", FontWeight = "650", LetterSpacing = "-.01em", LineHeight = "1.25" },
            H5 = new H5Typography { FontFamily = FontStack, FontSize = "1.25rem", FontWeight = "600" },
            H6 = new H6Typography { FontFamily = FontStack, FontSize = "1.125rem", FontWeight = "600" },
            Button = new ButtonTypography { FontFamily = FontStack, FontWeight = "600", TextTransform = "none" },
        },
    };

    /// <summary>A palette's main colours as <c>--mud-palette-*</c> CSS declarations, for a Dock host's light or dark.</summary>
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
