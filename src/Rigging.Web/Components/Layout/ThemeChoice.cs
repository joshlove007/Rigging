namespace Rigging.Web.Components.Layout;

/// <summary>Light, dark or follow the system, remembered in the <c>rigging_theme</c> cookie; no cookie means the system.</summary>
internal static class ThemeChoice
{
    public const string Cookie = "rigging_theme";
    public const string System = "system";
    public const string Light = "light";
    public const string Dark = "dark";

    public static string From(string? value) => value is Light or Dark ? value : System;
}
