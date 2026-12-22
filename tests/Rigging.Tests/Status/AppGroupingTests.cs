using Rigging.Web.Status;
using static Rigging.Tests.Status.Inv;

namespace Rigging.Tests.Status;

public sealed class AppGroupingTests
{
    [Fact]
    public void Compose_projects_become_one_app_and_standalone_containers_their_own()
    {
        var apps = AppGrouping.Group(Snapshot(
            Container("immich_server", project: "immich", service: "immich-server"),
            Container("immich_postgres", project: "immich", service: "database"),
            Container("/vaultwarden"),
            Container("sonarr", project: "arr", service: "sonarr")));

        Assert.Equal(["compose:arr", "compose:immich", "container:vaultwarden"], apps.Select(a => a.Id));
        var immich = apps.Single(a => a.Id == "compose:immich");
        Assert.Equal(AppKind.Compose, immich.Kind);
        Assert.Equal("immich", immich.Name);
        Assert.Equal(["immich_postgres", "immich_server"], immich.Containers.Select(c => c.Name));
        var vaultwarden = apps.Single(a => a.Kind == AppKind.Container);
        Assert.Equal("vaultwarden", vaultwarden.Name);
    }

    [Fact]
    public void An_empty_inventory_has_no_apps() => Assert.Empty(AppGrouping.Group(Snapshot()));
}
