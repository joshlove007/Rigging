using System.Security.AccessControl;
using System.Security.Principal;
using Rigging.Web.Data;
using Rigging.Web.Hosting;

namespace Rigging.Tests.OpsDocs;

/// <summary>A data folder Rigging can't use ends startup with one clear message, never a stack trace.</summary>
public sealed class DataFolderErrorTests : IDisposable
{
    private readonly string _root = Directory.CreateDirectory(
        Path.Combine(AppContext.BaseDirectory, "data-folder-tests", Guid.NewGuid().ToString("N"))).FullName;

    [Fact]
    public async Task A_folder_that_cannot_be_created_is_a_data_folder_error()
    {
        var file = Path.Combine(_root, "not-a-folder");
        await File.WriteAllTextAsync(file, "", TestContext.Current.CancellationToken);
        var path = Path.Combine(file, "data");

        var error = Assert.Throws<InvalidOperationException>(() => DataSetup.OwnerOnlyDirectory(path));

        Assert.IsAssignableFrom<IOException>(error.InnerException);
        Assert.Contains(path, error.Message, StringComparison.Ordinal);
        Assert.Equal(1, await StartupErrors.RunAsync(() => { DataSetup.OwnerOnlyDirectory(path); return Task.FromResult(0); }));
    }

    [Fact]
    public async Task On_windows_a_folder_the_user_cannot_write_is_a_data_folder_error_with_a_windows_remedy()
    {
        if (OperatingSystem.IsWindows())
        {
            var parent = new DirectoryInfo(Path.Combine(_root, "locked"));
            parent.Create();
            var me = WindowsIdentity.GetCurrent().User!;
            var deny = new FileSystemAccessRule(me, FileSystemRights.CreateDirectories | FileSystemRights.CreateFiles, AccessControlType.Deny);
            var security = parent.GetAccessControl();
            security.AddAccessRule(deny);
            parent.SetAccessControl(security);
            try
            {
                var path = Path.Combine(parent.FullName, "data");

                var error = Assert.Throws<InvalidOperationException>(() => DataSetup.OwnerOnlyDirectory(path));

                Assert.IsType<UnauthorizedAccessException>(error.InnerException);
                Assert.Contains("write access", error.Message, StringComparison.Ordinal);
                Assert.DoesNotContain("chown", error.Message, StringComparison.Ordinal);
                Assert.Equal(1, await StartupErrors.RunAsync(() => { DataSetup.OwnerOnlyDirectory(path); return Task.FromResult(0); }));
            }
            finally
            {
                security.RemoveAccessRule(deny);
                parent.SetAccessControl(security);
            }
        }
        else
        {
            Assert.Skip("Windows folder permissions only.");
        }
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (IOException)
        {
        }
    }
}
