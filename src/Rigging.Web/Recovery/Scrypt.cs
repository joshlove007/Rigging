using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Rigging.Web.Recovery;

/// <summary>
/// scrypt (RFC 7914), which .NET doesn't have. It's here because it's what age uses for a passphrase, so the recovery
/// export opens with the ordinary <c>age</c> tool. Checked against the RFC's vectors.
/// </summary>
internal static class Scrypt
{
    /// <param name="logN">The work factor: N is 2 to this power. Memory used is 128 × r × N bytes.</param>
    public static byte[] DeriveKey(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int logN, int r, int p, int length)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(logN, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(logN, 20);
        ArgumentOutOfRangeException.ThrowIfLessThan(r, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(p, 1);
        var n = 1 << logN;
        var blockBytes = 128 * r;
        var words = blockBytes / 4;
        var b = Rfc2898DeriveBytes.Pbkdf2(password, salt, 1, HashAlgorithmName.SHA256, blockBytes * p);
        var v = GC.AllocateUninitializedArray<uint>(checked(words * n));
        var x = new uint[words];
        var y = new uint[words];
        for (var lane = 0; lane < p; lane++)
        {
            var bytes = b.AsSpan(lane * blockBytes, blockBytes);
            for (var i = 0; i < words; i++)
            {
                x[i] = BinaryPrimitives.ReadUInt32LittleEndian(bytes[(i * 4)..]);
            }

            for (var i = 0; i < n; i++)
            {
                x.CopyTo(v.AsSpan(i * words, words));
                BlockMix(x, y);
                (x, y) = (y, x);
            }

            for (var i = 0; i < n; i++)
            {
                var from = v.AsSpan((int)(x[words - 16] & (uint)(n - 1)) * words, words);
                for (var k = 0; k < words; k++)
                {
                    x[k] ^= from[k];
                }

                BlockMix(x, y);
                (x, y) = (y, x);
            }

            for (var i = 0; i < words; i++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(bytes[(i * 4)..], x[i]);
            }
        }

        var key = Rfc2898DeriveBytes.Pbkdf2(password, b, 1, HashAlgorithmName.SHA256, length);
        CryptographicOperations.ZeroMemory(b);
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(v.AsSpan()));
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(x.AsSpan()));
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(y.AsSpan()));
        return key;
    }

    // BlockMix with Salsa20/8: 16-word blocks, the even results first, then the odd ones.
    private static void BlockMix(uint[] input, uint[] output)
    {
        var blocks = input.Length / 16;
        Span<uint> t = stackalloc uint[16];
        input.AsSpan(input.Length - 16).CopyTo(t);
        for (var i = 0; i < blocks; i++)
        {
            for (var k = 0; k < 16; k++)
            {
                t[k] ^= input[(i * 16) + k];
            }

            Salsa(t);
            t.CopyTo(output.AsSpan(((i / 2) + ((i & 1) * blocks / 2)) * 16, 16));
        }
    }

    private static void Salsa(Span<uint> b)
    {
        Span<uint> x = stackalloc uint[16];
        b.CopyTo(x);
        for (var i = 0; i < 4; i++)
        {
            Quarter(x, 0, 4, 8, 12);
            Quarter(x, 5, 9, 13, 1);
            Quarter(x, 10, 14, 2, 6);
            Quarter(x, 15, 3, 7, 11);
            Quarter(x, 0, 1, 2, 3);
            Quarter(x, 5, 6, 7, 4);
            Quarter(x, 10, 11, 8, 9);
            Quarter(x, 15, 12, 13, 14);
        }

        for (var i = 0; i < 16; i++)
        {
            b[i] += x[i];
        }
    }

    private static void Quarter(Span<uint> x, int a, int b, int c, int d)
    {
        x[b] ^= BitOperations.RotateLeft(x[a] + x[d], 7);
        x[c] ^= BitOperations.RotateLeft(x[b] + x[a], 9);
        x[d] ^= BitOperations.RotateLeft(x[c] + x[b], 13);
        x[a] ^= BitOperations.RotateLeft(x[d] + x[c], 18);
    }
}
