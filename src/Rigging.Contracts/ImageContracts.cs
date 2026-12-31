namespace Rigging.Contracts;

/// <summary>
/// <c>images.updates</c>: <see cref="Force"/> rechecks images whose last check is over ten minutes old, instead of six
/// hours. The agent only ever checks the images of its own containers.
/// </summary>
public sealed record ImageUpdatesArgs(bool Force = false);

/// <summary>What each of a host's images' registries says about its tag.</summary>
public sealed record ImageUpdateReport(DateTimeOffset CheckedAt, IReadOnlyList<ImageUpdate> Images);

/// <summary>
/// One image as its registry sees it. <see cref="Local"/> is the digest the host has, <see cref="Remote"/> the one the
/// tag points at now. <see cref="State"/> is one of <see cref="ImageUpdateStates"/>; <see cref="Message"/> is a fixed
/// sentence for people.
/// </summary>
public sealed record ImageUpdate(
    string Reference, string? Local, string? Remote, string State, string Message, DateTimeOffset CheckedAt);

public static class ImageUpdateStates
{
    public const string Current = "current";
    public const string Available = "available";

    /// <summary>Pinned to a digest: it only changes when someone changes it.</summary>
    public const string Pinned = "pinned";

    /// <summary>Nothing to compare: built on the host, no registry digest, or an unreadable name.</summary>
    public const string Unknown = "unknown";

    /// <summary>The registry wants a sign-in.</summary>
    public const string SignIn = "sign-in";

    public const string Unreachable = "unreachable";

    /// <summary>The registry asked Rigging to slow down; it isn't asked again until it said to.</summary>
    public const string Limited = "rate-limited";
}
