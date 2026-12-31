using Rigging.Web.Data;

namespace Rigging.Web.Expiry;

/// <summary>
/// One adapter that knows some things that expire (the extension point of the inventory). Add one with
/// <c>services.AddExpirySource&lt;T&gt;()</c>; <see cref="ExpiryService"/> reads every source on its schedule and
/// handles the dates set by hand, the warnings and the list.
/// <para>
/// A source reports metadata only: names, kinds, dates and where each thing is used. It never reads or returns a
/// secret's value. For example, <see cref="StoreExpirySource"/> reads the metadata each host's agent puts in its
/// stored inventory (<c>RiggingDb.Inventories</c>) and returns one item per secret, with <c>ManualDate: true</c> for
/// the ones whose expiry the store can't know.
/// </para>
/// </summary>
public interface IExpirySource
{
    /// <summary>
    /// Short and stable ("tls", "rigging", "connections", "store"). Item keys start with it and a colon, unless an item is
    /// the same thing another source lists (the store keys a connection's secret as the connections source does).
    /// </summary>
    string Id { get; }

    /// <summary>
    /// It reaches out over the network (TLS probes), so it runs on the schedule and on "Check now" only. A refresh after
    /// a date is set by hand reuses its last items.
    /// </summary>
    bool Probes { get; }

    /// <summary>What the source knows now. A failure throws, and the list keeps the source's last items with a note.</summary>
    Task<ExpirySourceResult> ReadAsync(ExpiryReadContext context, CancellationToken ct);
}

/// <summary>What a read gets: the database (scoped to this read) and the time it runs at.</summary>
public sealed record ExpiryReadContext(RiggingDb Db, IServiceProvider Services, DateTimeOffset Now);

public static class ExpirySourceRegistration
{
    /// <summary>Adds a source to the inventory.</summary>
    public static IServiceCollection AddExpirySource<T>(this IServiceCollection services) where T : class, IExpirySource
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddSingleton<IExpirySource, T>();
        return services;
    }
}
