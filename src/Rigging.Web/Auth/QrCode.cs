using System.Globalization;
using System.Text;

namespace Rigging.Web.Auth;

/// <summary>
/// A small QR code encoder (ISO/IEC 18004), enough for an <c>otpauth://</c> link: byte mode, error correction level M,
/// versions 1 to 40, the mask with the lowest penalty. Written here so the sign-in path needs no third-party package.
/// The structure follows the public specification: data and error correction codewords, interleaved, placed in a
/// zigzag around the finder, timing and alignment patterns, then masked.
/// </summary>
internal sealed class QrCode
{
    // Error correction codewords per block and number of blocks for level M, by version (index 0 unused).
    private static readonly int[] EccPerBlock =
        [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28];

    private static readonly int[] BlockCount =
        [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49];

    // Level M's two format bits are 00.
    private const int FormatBitsLevelM = 0;

    private readonly bool[,] _dark;
    private readonly bool[,] _function;

    public int Version { get; }

    public int Size { get; }

    public int Mask { get; }

    /// <summary>Whether the module at column <paramref name="x"/>, row <paramref name="y"/> is dark.</summary>
    public bool this[int x, int y] => _dark[y, x];

    private QrCode(int version, byte[] data, int? mask)
    {
        Version = version;
        Size = version * 4 + 17;
        _dark = new bool[Size, Size];
        _function = new bool[Size, Size];

        DrawFunctionPatterns();
        DrawCodewords(AddErrorCorrectionAndInterleave(data));

        if (mask is null)
        {
            var lowest = int.MaxValue;
            for (var candidate = 0; candidate < 8; candidate++)
            {
                ApplyMask(candidate);
                DrawFormatBits(candidate);
                var penalty = Penalty();
                if (penalty < lowest)
                {
                    lowest = penalty;
                    mask = candidate;
                }

                ApplyMask(candidate);
            }
        }

        Mask = mask!.Value;
        ApplyMask(Mask);
        DrawFormatBits(Mask);
    }

    public static QrCode Encode(string text, int? mask = null) => Encode(Encoding.UTF8.GetBytes(text), mask);

    public static QrCode Encode(byte[] data, int? mask = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (mask is < 0 or > 7)
        {
            throw new ArgumentOutOfRangeException(nameof(mask));
        }

        for (var version = 1; version <= 40; version++)
        {
            var capacity = DataCodewords(version) * 8;
            var countBits = version < 10 ? 8 : 16;
            if (4 + countBits + data.Length * 8 > capacity)
            {
                continue;
            }

            var bits = new List<bool>(capacity);
            Append(bits, 0b0100, 4);
            Append(bits, data.Length, countBits);
            foreach (var b in data)
            {
                Append(bits, b, 8);
            }

            Append(bits, 0, Math.Min(4, capacity - bits.Count));
            Append(bits, 0, (8 - bits.Count % 8) % 8);
            for (var pad = 0xEC; bits.Count < capacity; pad ^= 0xEC ^ 0x11)
            {
                Append(bits, pad, 8);
            }

            var codewords = new byte[bits.Count / 8];
            for (var i = 0; i < bits.Count; i++)
            {
                if (bits[i])
                {
                    codewords[i >> 3] |= (byte)(0x80 >> (i & 7));
                }
            }

            return new QrCode(version, codewords, mask);
        }

        throw new ArgumentException("Too much data for a QR code.", nameof(data));
    }

    /// <summary>Black modules on white with a 4-module quiet zone, scaled by the page.</summary>
    public string ToSvg(int border = 4)
    {
        var dimension = Size + border * 2;
        var svg = new StringBuilder();
        svg.Append(CultureInfo.InvariantCulture,
            $"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {dimension} {dimension}\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"QR code\">");
        svg.Append("<rect width=\"100%\" height=\"100%\" fill=\"#fff\"/><path fill=\"#000\" d=\"");
        for (var y = 0; y < Size; y++)
        {
            for (var x = 0; x < Size; x++)
            {
                if (_dark[y, x])
                {
                    svg.Append(CultureInfo.InvariantCulture, $"M{x + border},{y + border}h1v1h-1z");
                }
            }
        }

        return svg.Append("\"/></svg>").ToString();
    }

    private static void Append(List<bool> bits, int value, int count)
    {
        for (var i = count - 1; i >= 0; i--)
        {
            bits.Add(((value >> i) & 1) != 0);
        }
    }

    private static int RawDataModules(int version)
    {
        var result = (16 * version + 128) * version + 64;
        if (version >= 2)
        {
            var alignments = version / 7 + 2;
            result -= (25 * alignments - 10) * alignments - 55;
            if (version >= 7)
            {
                result -= 36;
            }
        }

        return result;
    }

    private static int DataCodewords(int version) => RawDataModules(version) / 8 - EccPerBlock[version] * BlockCount[version];

    private void SetFunction(int x, int y, bool dark)
    {
        _dark[y, x] = dark;
        _function[y, x] = true;
    }

    private void DrawFunctionPatterns()
    {
        for (var i = 0; i < Size; i++)
        {
            SetFunction(6, i, i % 2 == 0);
            SetFunction(i, 6, i % 2 == 0);
        }

        DrawFinder(3, 3);
        DrawFinder(Size - 4, 3);
        DrawFinder(3, Size - 4);

        var positions = AlignmentPositions();
        var last = positions.Length - 1;
        for (var i = 0; i < positions.Length; i++)
        {
            for (var j = 0; j < positions.Length; j++)
            {
                // Not where the finder patterns are.
                if ((i == 0 && j == 0) || (i == 0 && j == last) || (i == last && j == 0))
                {
                    continue;
                }

                for (var dy = -2; dy <= 2; dy++)
                {
                    for (var dx = -2; dx <= 2; dx++)
                    {
                        SetFunction(positions[i] + dx, positions[j] + dy, Math.Max(Math.Abs(dx), Math.Abs(dy)) != 1);
                    }
                }
            }
        }

        // Reserve the format areas now; the real bits are drawn once the mask is known.
        DrawFormatBits(0);
        DrawVersion();
    }

    // A finder pattern and its light separator.
    private void DrawFinder(int centerX, int centerY)
    {
        for (var dy = -4; dy <= 4; dy++)
        {
            for (var dx = -4; dx <= 4; dx++)
            {
                int x = centerX + dx, y = centerY + dy;
                if (x >= 0 && x < Size && y >= 0 && y < Size)
                {
                    var distance = Math.Max(Math.Abs(dx), Math.Abs(dy));
                    SetFunction(x, y, distance != 2 && distance != 4);
                }
            }
        }
    }

    private int[] AlignmentPositions()
    {
        if (Version == 1)
        {
            return [];
        }

        var count = Version / 7 + 2;
        var step = (Version * 8 + count * 3 + 5) / (count * 4 - 4) * 2;
        var result = new int[count];
        result[0] = 6;
        for (int i = count - 1, position = Size - 7; i >= 1; i--, position -= step)
        {
            result[i] = position;
        }

        return result;
    }

    private void DrawFormatBits(int mask)
    {
        var data = FormatBitsLevelM << 3 | mask;
        var remainder = data;
        for (var i = 0; i < 10; i++)
        {
            remainder = (remainder << 1) ^ ((remainder >> 9) * 0x537);
        }

        var bits = (data << 10 | remainder) ^ 0x5412;

        for (var i = 0; i <= 5; i++)
        {
            SetFunction(8, i, Bit(bits, i));
        }

        SetFunction(8, 7, Bit(bits, 6));
        SetFunction(8, 8, Bit(bits, 7));
        SetFunction(7, 8, Bit(bits, 8));
        for (var i = 9; i < 15; i++)
        {
            SetFunction(14 - i, 8, Bit(bits, i));
        }

        for (var i = 0; i < 8; i++)
        {
            SetFunction(Size - 1 - i, 8, Bit(bits, i));
        }

        for (var i = 8; i < 15; i++)
        {
            SetFunction(8, Size - 15 + i, Bit(bits, i));
        }

        // The module that is always dark.
        SetFunction(8, Size - 8, true);
    }

    private void DrawVersion()
    {
        if (Version < 7)
        {
            return;
        }

        var remainder = Version;
        for (var i = 0; i < 12; i++)
        {
            remainder = (remainder << 1) ^ ((remainder >> 11) * 0x1F25);
        }

        var bits = Version << 12 | remainder;
        for (var i = 0; i < 18; i++)
        {
            var bit = Bit(bits, i);
            int a = Size - 11 + i % 3, b = i / 3;
            SetFunction(a, b, bit);
            SetFunction(b, a, bit);
        }
    }

    private byte[] AddErrorCorrectionAndInterleave(byte[] data)
    {
        var blocks = BlockCount[Version];
        var eccLength = EccPerBlock[Version];
        var rawCodewords = RawDataModules(Version) / 8;
        var shortBlocks = blocks - rawCodewords % blocks;
        var shortLength = rawCodewords / blocks;
        var divisor = ReedSolomonDivisor(eccLength);

        var all = new byte[blocks][];
        for (int i = 0, offset = 0; i < blocks; i++)
        {
            var dataLength = shortLength - eccLength + (i < shortBlocks ? 0 : 1);
            var block = new byte[shortLength + 1];
            Array.Copy(data, offset, block, 0, dataLength);
            offset += dataLength;
            ReedSolomonRemainder(data.AsSpan(offset - dataLength, dataLength), divisor).CopyTo(block, block.Length - eccLength);
            all[i] = block;
        }

        var result = new List<byte>(rawCodewords);
        for (var i = 0; i < shortLength + 1; i++)
        {
            for (var j = 0; j < blocks; j++)
            {
                // Short blocks have one data codeword fewer; skip their padding slot.
                if (i != shortLength - eccLength || j >= shortBlocks)
                {
                    result.Add(all[j][i]);
                }
            }
        }

        return [.. result];
    }

    private static byte[] ReedSolomonDivisor(int degree)
    {
        var result = new byte[degree];
        result[degree - 1] = 1;
        var root = 1;
        for (var i = 0; i < degree; i++)
        {
            for (var j = 0; j < degree; j++)
            {
                result[j] = Multiply(result[j], root);
                if (j + 1 < degree)
                {
                    result[j] ^= result[j + 1];
                }
            }

            root = Multiply(root, 0x02);
        }

        return result;
    }

    private static byte[] ReedSolomonRemainder(ReadOnlySpan<byte> data, byte[] divisor)
    {
        var result = new byte[divisor.Length];
        foreach (var b in data)
        {
            var factor = b ^ result[0];
            Array.Copy(result, 1, result, 0, result.Length - 1);
            result[^1] = 0;
            for (var i = 0; i < result.Length; i++)
            {
                result[i] ^= Multiply(divisor[i], factor);
            }
        }

        return result;
    }

    // Multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x^2 + 1.
    private static byte Multiply(int x, int y)
    {
        var z = 0;
        for (var i = 7; i >= 0; i--)
        {
            z = (z << 1) ^ ((z >> 7) * 0x11D);
            z ^= ((y >> i) & 1) * x;
        }

        return (byte)z;
    }

    private void DrawCodewords(byte[] data)
    {
        var i = 0;
        for (var right = Size - 1; right >= 1; right -= 2)
        {
            // Skip the vertical timing pattern.
            if (right == 6)
            {
                right = 5;
            }

            for (var vertical = 0; vertical < Size; vertical++)
            {
                for (var j = 0; j < 2; j++)
                {
                    var x = right - j;
                    var upward = ((right + 1) & 2) == 0;
                    var y = upward ? Size - 1 - vertical : vertical;
                    if (!_function[y, x] && i < data.Length * 8)
                    {
                        _dark[y, x] = Bit(data[i >> 3], 7 - (i & 7));
                        i++;
                    }
                }
            }
        }
    }

    private void ApplyMask(int mask)
    {
        for (var y = 0; y < Size; y++)
        {
            for (var x = 0; x < Size; x++)
            {
                var invert = mask switch
                {
                    0 => (x + y) % 2 == 0,
                    1 => y % 2 == 0,
                    2 => x % 3 == 0,
                    3 => (x + y) % 3 == 0,
                    4 => (x / 3 + y / 2) % 2 == 0,
                    5 => x * y % 2 + x * y % 3 == 0,
                    6 => (x * y % 2 + x * y % 3) % 2 == 0,
                    _ => ((x + y) % 2 + x * y % 3) % 2 == 0,
                };
                if (invert && !_function[y, x])
                {
                    _dark[y, x] = !_dark[y, x];
                }
            }
        }
    }

    // The specification's four penalty rules. Any mask gives a valid code; the lowest penalty just scans best.
    private int Penalty()
    {
        var penalty = 0;
        for (var line = 0; line < Size; line++)
        {
            penalty += LinePenalty(i => _dark[line, i]) + LinePenalty(i => _dark[i, line]);
        }

        var dark = 0;
        for (var y = 0; y < Size; y++)
        {
            for (var x = 0; x < Size; x++)
            {
                if (_dark[y, x])
                {
                    dark++;
                }

                if (x < Size - 1 && y < Size - 1 && _dark[y, x] == _dark[y, x + 1] && _dark[y, x] == _dark[y + 1, x] &&
                    _dark[y, x] == _dark[y + 1, x + 1])
                {
                    penalty += 3;
                }
            }
        }

        var total = Size * Size;
        var k = (Math.Abs(dark * 20 - total * 10) + total - 1) / total - 1;
        return penalty + k * 10;
    }

    private int LinePenalty(Func<int, bool> module)
    {
        var penalty = 0;
        var run = 1;
        for (var i = 1; i <= Size; i++)
        {
            if (i < Size && module(i) == module(i - 1))
            {
                run++;
                continue;
            }

            if (run >= 5)
            {
                penalty += run - 2;
            }

            run = 1;
        }

        // Finder-like 1:1:3:1:1 with four light modules on either side (outside the symbol counts as light).
        bool Dark(int i) => i >= 0 && i < Size && module(i);
        bool Light(int from) => !Dark(from) && !Dark(from + 1) && !Dark(from + 2) && !Dark(from + 3);
        for (var i = 0; i + 7 <= Size; i++)
        {
            if (Dark(i) && !Dark(i + 1) && Dark(i + 2) && Dark(i + 3) && Dark(i + 4) && !Dark(i + 5) && Dark(i + 6) &&
                (Light(i - 4) || Light(i + 7)))
            {
                penalty += 40;
            }
        }

        return penalty;
    }

    private static bool Bit(int value, int index) => ((value >> index) & 1) != 0;
}
