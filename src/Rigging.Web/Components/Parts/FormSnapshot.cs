using System.Text.Json;
using System.Text.Json.Serialization.Metadata;

namespace Rigging.Web.Components.Parts;

/// <summary>
/// What a settings form held when it was loaded or last saved, so the page knows whether it has unsaved changes
/// (<see cref="UnsavedChangesBar"/>) and can put them back. It compares the form as JSON, so every value the form
/// edits counts, nested settings classes included, and each value as what it is at run time: a field declared as a
/// base class (<c>DownloaderSettings</c>) holding a subclass (<c>DelugeSettings</c>) compares the subclass's values too.
/// Ported from HomePort (src/HomePort.Web/Components/Admin/FormSnapshot.cs at ae4644a4); only the namespace changed.
/// </summary>
internal sealed class FormSnapshot
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    // For comparing only: properties whose type can hold a subclass are written as the object they hold.
    private static readonly JsonSerializerOptions Compare = new(JsonSerializerDefaults.Web)
    {
        TypeInfoResolver = new DefaultJsonTypeInfoResolver { Modifiers = { ByRuntimeType } },
    };

    private string? _saved;
    private string? _restorable;

    /// <summary>Remembers <paramref name="form"/> as saved: call it after loading and after a successful save.</summary>
    public void Take(object form)
    {
        _saved = Serialize(form, Compare);
        _restorable = Serialize(form, Json);
    }

    /// <summary>Whether <paramref name="form"/> differs from what was saved. False before anything was taken.</summary>
    public bool IsDirty(object? form) => _saved is not null && form is not null && Serialize(form, Compare) != _saved;

    /// <summary>A fresh copy of the saved form, for Discard.</summary>
    public T Restore<T>()
        where T : class =>
        JsonSerializer.Deserialize<T>(_restorable ?? throw new InvalidOperationException("Nothing was saved yet."), Json)!;

    /// <summary>
    /// A deep copy of <paramref name="form"/> as it is now, for a save: the page stays editable while it saves, so
    /// write the copy and <see cref="Take"/> it afterwards; anything edited meanwhile then still counts as unsaved.
    /// </summary>
    public static T Copy<T>(T form)
        where T : class =>
        (T)JsonSerializer.Deserialize(Serialize(form, Json), form.GetType(), Json)!;

    private static string Serialize(object form, JsonSerializerOptions options) => JsonSerializer.Serialize(form, form.GetType(), options);

    /// <summary>
    /// One field after its page read the saved settings again because of another change (an app saved, a switch turned
    /// on): what the person typed when they had changed it from what was saved before, else the value just read. So
    /// unsaved edits survive a reload they had nothing to do with.
    /// </summary>
    public static T KeepEdited<T>(T edited, T savedBefore, T reloaded) =>
        EqualityComparer<T>.Default.Equals(edited, savedBefore) ? reloaded : edited;

    // System.Text.Json writes a property as its declared type; declared as object, it writes the runtime type.
    private static void ByRuntimeType(JsonTypeInfo type)
    {
        if (type.Kind != JsonTypeInfoKind.Object)
        {
            return;
        }

        for (var i = 0; i < type.Properties.Count; i++)
        {
            var property = type.Properties[i];
            if (property.Get is not { } get || property.IsExtensionData || property.CustomConverter is not null || !CanHoldSubclass(property.PropertyType))
            {
                continue;
            }

            var asObject = type.CreateJsonPropertyInfo(typeof(object), property.Name);
            asObject.Get = get;
            asObject.ShouldSerialize = property.ShouldSerialize;
            asObject.Order = property.Order;
            type.Properties[i] = asObject;
        }
    }

    private static bool CanHoldSubclass(Type type) =>
        type.IsClass && !type.IsSealed && type != typeof(object) && type != typeof(string);
}
