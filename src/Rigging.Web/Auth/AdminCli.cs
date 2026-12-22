using System.Globalization;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Audit;
using Rigging.Web.Data;

namespace Rigging.Web.Auth;

/// <summary>
/// <c>dotnet Rigging.Web.dll admin &lt;command&gt;</c>, run on the server (in the container: <c>docker exec</c>):
/// <c>create &lt;name&gt;</c> (the password comes from stdin, never the command line), <c>list</c>,
/// <c>reset-password &lt;name&gt;</c> (stdin too), <c>reset-totp &lt;name&gt;</c>, <c>disable &lt;name&gt;</c> and <c>enable &lt;name&gt;</c>.
/// Each change, its audit entry and the end of the admin's sessions are committed together, and success is printed only
/// after the commit.
/// </summary>
internal static class AdminCli
{
    private const string Actor = "system (admin command)";

    public static bool Matches(string[] args) => args is ["admin", ..];

    public static Task<int> RunAsync(string[] args) =>
        RunAsync(args, Console.In, Console.Out, Console.Error, Console.IsInputRedirected ? null : ReadHidden);

    /// <param name="readHidden">Asks for a line without echoing it, at a terminal; null when stdin is redirected.</param>
    internal static async Task<int> RunAsync(
        string[] args, TextReader input, TextWriter output, TextWriter error, Func<string, string?>? readHidden = null)
    {
        if (args is not ["admin", var command, ..] || command is not ("create" or "list" or "reset-password" or "reset-totp" or "disable" or "enable"))
        {
            await error.WriteLineAsync("Usage: admin create <name> | admin list | admin reset-password <name> | admin reset-totp <name> | admin disable <name> | admin enable <name>");
            return 2;
        }

        // Settings such as --Rigging:DataPath=... may follow; plain words aren't settings and are ignored by the builder.
        var builder = WebApplication.CreateBuilder(args);
        builder.Logging.ClearProviders();
        builder.AddRiggingData();
        await using var app = builder.Build();
        await app.MigrateAsync();
        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();

        if (command == "list")
        {
            return await ListAsync(db, output);
        }

        if (AdminNames.Normalize(args.Length > 2 ? args[2] : null) is not { } name)
        {
            await error.WriteLineAsync($"Give a user name: 1 to {AdminNames.MaxLength} of a-z, 0-9, '.', '_' and '-'.");
            return 2;
        }

        if (command == "create")
        {
            return await CreateAsync(db, name, input, output, error, readHidden);
        }

        // A new password is read before anything changes, so a typo leaves the account as it was.
        string? newPassword = null;
        if (command == "reset-password" && (newPassword = await ReadNewPasswordAsync(name, input, error, readHidden)) is null)
        {
            return 1;
        }

        string message;
        await using (var transaction = await db.Database.BeginTransactionAsync())
        {
            if (await db.Admins.FirstOrDefaultAsync(a => a.UserName == name) is not { } admin)
            {
                await error.WriteLineAsync($"There's no admin called {name}.");
                return 1;
            }

            // Every change here is a credential change: it voids any sign-in or authenticator setup in progress.
            admin.CredentialStamp = CredentialStamps.New();
            switch (command)
            {
                case "reset-password":
                    admin.PasswordHash = AdminPasswords.Hash(newPassword!);
                    AuditLog.Add(db, Actor, "admin.password.reset", $"admin {name}");
                    message = $"The password for {name} is changed and they're signed out everywhere.";
                    break;
                case "reset-totp":
                    admin.TotpSecretProtected = null;
                    admin.LastTotpStep = null;
                    AuditLog.Add(db, Actor, "admin.totp.reset", $"admin {name}");
                    message = $"Two-factor sign-in for {name} is reset; they set it up again at their next sign-in.";
                    break;
                case "disable":
                    admin.Disabled = true;
                    AuditLog.Add(db, Actor, "admin.disabled", $"admin {name}");
                    message = $"{name} is disabled and signed out everywhere.";
                    break;
                default:
                    admin.Disabled = false;
                    AuditLog.Add(db, Actor, "admin.enabled", $"admin {name}");
                    message = $"{name} can sign in again.";
                    break;
            }

            await db.SaveChangesAsync();
            if (command != "enable")
            {
                await AdminSessions.RevokeAllAsync(db, admin.Id, CancellationToken.None);
            }

            await transaction.CommitAsync();
        }

        await output.WriteLineAsync(message);
        return 0;
    }

    private static async Task<int> CreateAsync(
        RiggingDb db, string name, TextReader input, TextWriter output, TextWriter error, Func<string, string?>? readHidden)
    {
        if (await db.Admins.AnyAsync(a => a.UserName == name))
        {
            await error.WriteLineAsync($"There's already an admin called {name}.");
            return 1;
        }

        if (await ReadNewPasswordAsync(name, input, error, readHidden) is not { } password)
        {
            return 1;
        }

        db.Admins.Add(new Admin
        {
            UserName = name,
            PasswordHash = AdminPasswords.Hash(password),
            CreatedAt = DateTimeOffset.UtcNow,
            CredentialStamp = CredentialStamps.New(),
        });
        AuditLog.Add(db, Actor, "admin.created", $"admin {name}");
        await db.SaveChangesAsync();
        await output.WriteLineAsync($"Created admin {name}. They set up two-factor sign-in the first time they sign in.");
        return 0;
    }

    /// <summary>A new password from the terminal (twice, hidden) or the first line of stdin; null, with a message, if unusable.</summary>
    private static async Task<string?> ReadNewPasswordAsync(string name, TextReader input, TextWriter error, Func<string, string?>? readHidden)
    {
        string? password;
        if (readHidden is not null)
        {
            password = readHidden($"Password for {name} (at least {AdminPasswords.MinLength} characters): ");
            if (password != readHidden("Again: "))
            {
                await error.WriteLineAsync("The two passwords don't match.");
                return null;
            }
        }
        else
        {
            password = await input.ReadLineAsync();
        }

        if (AdminPasswords.Problem(password) is { } problem)
        {
            await error.WriteLineAsync(problem);
            return null;
        }

        return password;
    }

    private static async Task<int> ListAsync(RiggingDb db, TextWriter output)
    {
        var admins = await db.Admins.OrderBy(a => a.UserName).ToListAsync();
        if (admins.Count == 0)
        {
            await output.WriteLineAsync("No admins yet. Create one with: admin create <name>");
            return 0;
        }

        foreach (var admin in admins)
        {
            var status = admin.Disabled ? "disabled" : admin.TotpSecretProtected is null ? "two-factor not set up" : "active";
            var lastSignIn = admin.LastSignInAt?.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture) ?? "never";
            await output.WriteLineAsync($"{admin.UserName,-24} {status,-22} last sign-in {lastSignIn}");
        }

        return 0;
    }

    private static string? ReadHidden(string prompt)
    {
        Console.Write(prompt);
        var line = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                break;
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                if (line.Length > 0)
                {
                    line.Length--;
                }
            }
            else if (!char.IsControl(key.KeyChar))
            {
                line.Append(key.KeyChar);
            }
        }

        Console.WriteLine();
        return line.ToString();
    }
}
