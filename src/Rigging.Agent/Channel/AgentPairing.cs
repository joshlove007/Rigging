using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Rigging.Agent.Inventory;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Agent.Channel;

/// <summary>
/// <c>rigging-agent pair</c> (docs/design.md §4.1): makes new keys, trades them and the one-time code for a host id and
/// the control plane's key, saves them, and prints the 6-word fingerprint for the admin to compare with the UI. Keys are
/// only written once the control plane accepted them, so a failed re-pair leaves the old pairing working.
/// </summary>
internal static partial class AgentPairing
{
    /// <param name="onRefused">Called when Rigging itself turned the code down, so sending it again can't help.</param>
    public static async Task<int> PairAsync(
        HttpClient http, Uri controlPlane, string code, AgentState state, TimeProvider time, TextWriter output, CancellationToken ct,
        Action? onRefused = null)
    {
        if (!controlPlane.IsAbsoluteUri || controlPlane.Scheme is not ("http" or "https"))
        {
            output.WriteLine("--url must be the http or https address of Rigging.");
            return 2;
        }

        // Redeeming the code uses it up, so make sure the keys can be saved before sending it.
        ct.ThrowIfCancellationRequested();
        if (state.CheckWritable() is { } problem)
        {
            output.WriteLine(problem);
            return 1;
        }

        // One pair at a time per state folder, from before the request until the save is done, so two runs can't
        // interleave their file swaps.
        var (pairLock, lockProblem) = state.TryLock();
        if (pairLock is null)
        {
            output.WriteLine(lockProblem);
            return 1;
        }

        using var heldLock = pairLock;

        // The old pairing is read now, before the code is used, so an unreadable one stops pairing while the code is
        // still good; the result is reused for the journal entry.
        PairingInfo? previous;
        try
        {
            previous = state.ReadPairing();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            output.WriteLine($"Can't read the existing pairing in {state.PairingPath}: {ex.Message}");
            output.WriteLine("Fix its permissions (chmod 600) or remove it, then run pair again. The code wasn't sent, so it's still valid.");
            return 1;
        }

        using var signing = SigningKey.Create();
        using var sealing = X25519DiffieHellman.IsSupported ? X25519DiffieHellman.GenerateKey() : null;
        var sealingPublic = sealing is null ? null : Convert.ToBase64String(sealing.ExportSubjectPublicKeyInfo());
        var request = new PairRequest(code, signing.PublicKey, sealingPublic, AgentOperations.AgentVersion);

        HttpResponseMessage response;
        try
        {
            response = await http.PostAsJsonAsync(Endpoint(controlPlane, ChannelPaths.Pair), request, RiggingJson.Options, ct);
        }
        catch (HttpRequestException ex)
        {
            output.WriteLine($"Couldn't reach {controlPlane}: {ex.Message}");
            return 1;
        }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested)
        {
            // HttpClient.Timeout, not Ctrl+C (that propagates). The request may have reached Rigging.
            output.WriteLine($"Rigging at {controlPlane} didn't answer in time. Nothing was saved here.");
            output.WriteLine("The code may or may not have been used: try pair again with it, and if Rigging says it's used up, make a new one.");
            return 1;
        }

        using (response)
        {
            if ((int)response.StatusCode is >= 300 and < 400)
            {
                output.WriteLine($"Rigging answered with a redirect to {RedirectOrigin(response, controlPlane)}; use the final address in --url.");
                output.WriteLine("The code wasn't sent there and nothing was saved.");
                return 1;
            }

            if (!response.IsSuccessStatusCode)
            {
                output.WriteLine(await RefusalAsync(response, onRefused, ct));
                return 1;
            }

            PairResponse? paired;
            try
            {
                paired = await response.Content.ReadFromJsonAsync<PairResponse>(RiggingJson.Options, ct);
            }
            catch (JsonException)
            {
                paired = null;
            }

            if (paired?.HostId is not { } hostId || !HostIdPattern().IsMatch(hostId) || !PeerKey.IsValid(paired.ControlPlaneKey))
            {
                output.WriteLine("Rigging sent an answer this agent doesn't understand. Nothing was saved.");
                return 1;
            }

            var fingerprint = Fingerprint.Compute(paired.ControlPlaneKey, signing.PublicKey, sealingPublic, hostId);
            if (fingerprint != paired.Fingerprint)
            {
                output.WriteLine("The fingerprint Rigging sent doesn't match the keys. Nothing was saved.");
                return 1;
            }

            var url = controlPlane.GetLeftPart(UriPartial.Path).TrimEnd('/');
            var now = time.GetUtcNow();
            IReadOnlyList<string> leftovers;
            try
            {
                // All or nothing: a failure here leaves the previous keys and pairing exactly as they were.
                leftovers = AgentState.ReplaceAll(
                [
                    (state.SigningKeyPath, signing.ExportPkcs8Pem()),
                    (state.SealingKeyPath, sealing?.ExportPkcs8PrivateKeyPem()),
                    (state.PairingPath, AgentState.PairingJson(new PairingInfo(hostId, paired.ControlPlaneKey, url, fingerprint, now))),
                ], ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                output.WriteLine($"Cancelled after Rigging accepted the code. Nothing in {state.Directory} was changed; make a new code to pair.");
                throw;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                output.WriteLine($"Rigging accepted the code, but saving the pairing in {state.Directory} failed: {ex.Message}");
                output.WriteLine($"Nothing in {state.Directory} was changed. The code is used up; make a new one in Rigging and pair again.");
                return 1;
            }

            if (leftovers.Count > 0)
            {
                // The new pairing is in place; only removing the old copies failed.
                output.WriteLine($"Warning: couldn't remove the old files {string.Join(", ", leftovers)}. They hold the old keys; delete them.");
            }

            var at = now.ToString("O", CultureInfo.InvariantCulture);
            try
            {
                state.AppendJournal(previous is null
                    ? $"{at} paired: host {hostId}, control plane {url}, fingerprint {fingerprint}"
                    : $"{at} re-paired: host {previous.HostId} -> {hostId}, control plane {url}, fingerprint {fingerprint}, old keys replaced");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                output.WriteLine($"Paired, but the journal entry couldn't be written: {ex.Message}");
            }

            output.WriteLine($"Paired with {url} as host {hostId}.");
            output.WriteLine();
            output.WriteLine($"    Fingerprint: {fingerprint}");
            output.WriteLine();
            output.WriteLine("Check that Rigging shows the same six words for this host. If they differ, remove the host in Rigging.");
            return 0;
        }
    }

    /// <summary>
    /// The HTTP client for pairing. It never follows redirects: a 307 or 308 would send the one-time code to wherever
    /// the redirect points.
    /// </summary>
    public static HttpClient CreateHttpClient() => new(CreateHandler()) { Timeout = TimeSpan.FromSeconds(30) };

    internal static SocketsHttpHandler CreateHandler() => new() { AllowAutoRedirect = false };

    /// <summary>Where a redirect points, as scheme, host and port only: a full Location could carry secrets.</summary>
    internal static string RedirectOrigin(HttpResponseMessage response, Uri controlPlane)
    {
        if (response.Headers.Location is not { } location)
        {
            return "an address it didn't give";
        }

        var target = location.IsAbsoluteUri ? location : new Uri(controlPlane, location);
        return target.Scheme is "http" or "https"
            ? $"{target.Scheme}://{target.Host}{(target.IsDefaultPort ? "" : $":{target.Port}")}"
            : "a non-web address";
    }

    /// <summary>The control plane's address plus an agent path, keeping any path base (https://x/rigging).</summary>
    internal static Uri Endpoint(Uri controlPlane, string path) =>
        new(controlPlane.GetLeftPart(UriPartial.Path).TrimEnd('/') + path, UriKind.Absolute);

    private static async Task<string> RefusalAsync(HttpResponseMessage response, Action? onRefused, CancellationToken ct)
    {
        if (response.StatusCode == HttpStatusCode.TooManyRequests)
        {
            return "Too many pairing attempts from this address. Wait a minute and try again.";
        }

        string? error = null;
        try
        {
            error = (await response.Content.ReadFromJsonAsync<JsonElement>(ct)).GetProperty("error").GetString();
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
        {
        }

        if (error is "invalid-code" or "code-not-usable")
        {
            onRefused?.Invoke();
        }

        return error switch
        {
            "invalid-code" => "Rigging doesn't know that code. Check it, or make a new one in Rigging.",
            "code-not-usable" => "That code has expired or was already used. Make a new one in Rigging.",
            "invalid-request" => "Rigging refused the request. Is this agent version supported?",
            _ => $"Pairing failed ({(int)response.StatusCode}).",
        };
    }

    [GeneratedRegex("^[0-9A-Za-z_-]{1,64}$")]
    private static partial Regex HostIdPattern();
}
