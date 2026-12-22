using Rigging.Contracts.Channel;
using Rigging.Web.Data;

namespace Rigging.Web.Agents;

/// <summary>
/// The control plane's own channel signing key, in <c>&lt;data&gt;/keys/control-plane.key</c> (PKCS#8, owner-only),
/// created on first use.
/// </summary>
public sealed class ControlPlaneKey(IConfiguration config, IHostEnvironment env) : IDisposable
{
    private readonly Lazy<SigningKey> _key = new(() =>
        SigningKey.LoadOrCreate(Path.Combine(DataSetup.DataPath(config, env), "keys", "control-plane.key")));

    public SigningKey Key => _key.Value;

    /// <summary>SubjectPublicKeyInfo, base64.</summary>
    public string PublicKey => Key.PublicKey;

    public void Dispose()
    {
        if (_key.IsValueCreated)
        {
            _key.Value.Dispose();
        }
    }
}
