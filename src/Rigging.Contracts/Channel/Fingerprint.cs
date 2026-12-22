using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Rigging.Contracts.Channel;

/// <summary>
/// The 6-word fingerprint both sides show at pairing (docs/design.md §4.1). It's the first 48 bits of SHA-256 over
/// the control plane's key, the agent's signing key, the agent's sealing key (when it has one) and the host id, each
/// length-prefixed, one word per byte. The sealing key is included so a substituted sealing key changes the words too.
/// </summary>
public static class Fingerprint
{
    private static readonly byte[] Domain = "rigging/fingerprint/v1\n"u8.ToArray();

    /// <summary>The words joined with spaces, for example "otter maple comet lunar pilot ember".</summary>
    public static string Compute(string controlPlaneKey, string agentSigningKey, string? agentSealingKey, string hostId)
    {
        var buffer = new ArrayBufferWriter<byte>();
        buffer.Write(Domain);
        Append(buffer, Convert.FromBase64String(controlPlaneKey));
        Append(buffer, Convert.FromBase64String(agentSigningKey));
        Append(buffer, agentSealingKey is null ? [] : Convert.FromBase64String(agentSealingKey));
        Append(buffer, Encoding.UTF8.GetBytes(hostId));
        var hash = SHA256.HashData(buffer.WrittenSpan);
        return string.Join(' ', hash.Take(6).Select(b => Words[b]));
    }

    private static void Append(ArrayBufferWriter<byte> buffer, ReadOnlySpan<byte> bytes)
    {
        BinaryPrimitives.WriteInt32BigEndian(buffer.GetSpan(4), bytes.Length);
        buffer.Advance(4);
        buffer.Write(bytes);
    }

    // 256 short, distinct, everyday words: one per byte value. Never reorder; both sides must agree.
    internal static readonly string[] Words =
    [
        "acorn", "actor", "agent", "alarm", "album", "amber", "angle", "ankle", "apple", "apron", "arena", "arrow", "atlas", "attic", "award", "bacon",
        "badge", "baker", "banjo", "barn", "basil", "beach", "beard", "bench", "berry", "bike", "bison", "blade", "blank", "blaze", "bloom", "board",
        "boat", "bonus", "book", "boot", "bread", "brick", "brush", "bucket", "buddy", "cabin", "cable", "cactus", "camel", "candy", "canoe", "cargo",
        "carpet", "castle", "cedar", "chair", "chalk", "cheese", "cherry", "chess", "cider", "cliff", "clock", "cloud", "clover", "coast", "cobra", "comet",
        "coral", "cotton", "couch", "cover", "crane", "crown", "cube", "daisy", "dance", "delta", "denim", "desk", "diary", "dock", "dolphin", "donut",
        "dragon", "drum", "eagle", "earth", "easel", "echo", "elbow", "elder", "ember", "engine", "fable", "falcon", "feast", "fence", "ferry", "field",
        "flame", "flute", "forest", "fossil", "fox", "frost", "fruit", "galaxy", "garden", "gecko", "giant", "ginger", "glass", "globe", "glove", "goat",
        "grape", "gravy", "grill", "guitar", "hammer", "harbor", "hazel", "heart", "hedge", "helmet", "heron", "hill", "honey", "hotel", "igloo", "image",
        "index", "ink", "iron", "island", "ivory", "jacket", "jaguar", "jelly", "jewel", "juice", "jungle", "kayak", "kettle", "king", "kite", "kiwi",
        "koala", "ladder", "lake", "lamp", "lemon", "lever", "lily", "lion", "lobster", "locket", "lunar", "lyric", "magnet", "mango", "maple", "marble",
        "meadow", "melon", "metal", "meteor", "mint", "mirror", "monkey", "moose", "motor", "mouse", "muffin", "napkin", "nectar", "needle", "nest", "noodle",
        "north", "novel", "nugget", "oasis", "ocean", "olive", "onion", "opera", "orange", "orbit", "otter", "owl", "oyster", "paddle", "panda", "paper",
        "parrot", "pasta", "peach", "pearl", "pencil", "pepper", "piano", "pilot", "pizza", "planet", "plum", "pocket", "poem", "pony", "puzzle", "quartz",
        "quilt", "rabbit", "radio", "raven", "ribbon", "river", "robot", "rocket", "ruby", "saddle", "salad", "salmon", "sand", "scarf", "shadow", "shell",
        "silver", "sketch", "socket", "spider", "spoon", "stone", "storm", "sugar", "summer", "sunset", "table", "tiger", "toast", "tomato", "torch", "tower",
        "train", "tulip", "turtle", "velvet", "violin", "wagon", "walnut", "water", "whale", "window", "winter", "wizard", "yacht", "yogurt", "zebra", "zipper",
    ];
}
