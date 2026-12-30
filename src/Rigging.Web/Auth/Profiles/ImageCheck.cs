using System.Buffers.Binary;

namespace Rigging.Web.Auth.Profiles;

/// <summary>
/// Checks that a JPEG, PNG, GIF, WebP or ICO file is complete and well formed, since HomePort has no image library to decode
/// one: a header with real dimensions, every block inside the file, the image data and the end marker present, and for
/// PNG every chunk's checksum. That catches cut-off downloads, mangled directory attributes and files that only start
/// like an image. Pixel data isn't decompressed.
/// </summary>
internal static class ImageCheck
{
    private static readonly uint[] CrcTable = BuildCrcTable();

    /// <summary>Whether <paramref name="bytes"/> is a well-formed image of the type <paramref name="extension"/> names (<c>.png</c>, <c>.jpg</c>, <c>.gif</c>, <c>.webp</c>, <c>.ico</c>).</summary>
    public static bool IsWellFormed(ReadOnlySpan<byte> bytes, string extension) => extension switch
    {
        ".png" => IsPng(bytes),
        ".jpg" => IsJpeg(bytes),
        ".gif" => IsGif(bytes),
        ".webp" => IsWebp(bytes),
        ".ico" => IsIco(bytes),
        _ => false,
    };

    // ICO: a directory of at least one entry (at most MaxIcoImages), every entry's data inside the file, past the
    // directory and not overlapping another entry's, and at least one image that is a well-formed PNG or a BMP DIB
    // (header, color masks, palette, pixel rows and, below 32 bits, the mask rows all present). Overlaps are refused so
    // the bytes checked never exceed the file.
    private const int MaxIcoImages = 256;

    private static bool IsIco(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 6 || BinaryPrimitives.ReadUInt16LittleEndian(bytes) != 0 || BinaryPrimitives.ReadUInt16LittleEndian(bytes[2..]) is not (1 or 2))
        {
            return false;
        }

        int count = BinaryPrimitives.ReadUInt16LittleEndian(bytes[4..]);
        var directoryEnd = 6L + (16L * count);
        if (count == 0 || count > MaxIcoImages || directoryEnd > bytes.Length)
        {
            return false;
        }

        var entries = new (long Offset, long Size)[count];
        for (var i = 0; i < count; i++)
        {
            var entry = bytes.Slice(6 + (16 * i), 16);
            long size = BinaryPrimitives.ReadUInt32LittleEndian(entry[8..]);
            long offset = BinaryPrimitives.ReadUInt32LittleEndian(entry[12..]);
            if (size == 0 || offset < directoryEnd || offset + size > bytes.Length)
            {
                return false;
            }

            entries[i] = (offset, size);
        }

        Array.Sort(entries);
        for (var i = 1; i < entries.Length; i++)
        {
            if (entries[i - 1].Offset + entries[i - 1].Size > entries[i].Offset)
            {
                return false;
            }
        }

        foreach (var (offset, size) in entries)
        {
            var image = bytes.Slice((int)offset, (int)size);
            if (image.StartsWith((ReadOnlySpan<byte>)[0x89, 0x50, 0x4E, 0x47]) ? IsPng(image) : IsDib(image))
            {
                return true;
            }
        }

        return false;
    }

    // A BITMAPINFOHEADER (or a later, longer version) as icons hold it: the height counts the image and its AND mask (one
    // bit per pixel, rows padded to 4 bytes). Below 32 bits the mask is the only transparency, so its rows must be there;
    // a 32-bit image has an alpha channel and its mask may be left out.
    private static bool IsDib(ReadOnlySpan<byte> image)
    {
        if (image.Length < 40)
        {
            return false;
        }

        long headerSize = BinaryPrimitives.ReadUInt32LittleEndian(image);
        var width = BinaryPrimitives.ReadInt32LittleEndian(image[4..]);
        var height = BinaryPrimitives.ReadInt32LittleEndian(image[8..]);
        var planes = BinaryPrimitives.ReadUInt16LittleEndian(image[12..]);
        var bits = BinaryPrimitives.ReadUInt16LittleEndian(image[14..]);
        var compression = BinaryPrimitives.ReadUInt32LittleEndian(image[16..]);
        long colorsUsed = BinaryPrimitives.ReadUInt32LittleEndian(image[32..]);
        if (headerSize is not (40 or 52 or 56 or 108 or 124) || headerSize > image.Length || width is < 1 or > 4096 ||
            height is < 2 or > 8192 || planes != 1 || bits is not (1 or 4 or 8 or 16 or 24 or 32) || compression is not (0 or 3))
        {
            return false;
        }

        var palette = bits <= 8 ? (colorsUsed is > 0 and <= 256 ? colorsUsed : 1L << bits) * 4 : 0;
        // With BI_BITFIELDS a 40-byte header is followed by the red, green and blue masks; longer headers hold them.
        var colorMasks = compression == 3 && headerSize == 40 ? 12 : 0;
        var rowBytes = ((((long)width * bits) + 31) / 32) * 4;
        var maskRowBytes = (((long)width + 31) / 32) * 4;
        var rows = height / 2;
        var mask = bits == 32 ? 0 : maskRowBytes * rows;
        return headerSize + colorMasks + palette + (rowBytes * rows) + mask <= image.Length;
    }

    // PNG: IHDR first, a palette before the data when the image needs one, IDAT chunks with some data, then IEND.
    private static bool IsPng(ReadOnlySpan<byte> bytes)
    {
        if (!bytes.StartsWith((ReadOnlySpan<byte>)[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]))
        {
            return false;
        }

        var position = 8;
        var needsPalette = false;
        var sawPalette = false;
        var sawData = false;
        while (position <= bytes.Length - 12)
        {
            var length = BinaryPrimitives.ReadUInt32BigEndian(bytes[position..]);
            if (length > (uint)(bytes.Length - position - 12))
            {
                return false;
            }

            var typeAndData = bytes.Slice(position + 4, 4 + (int)length);
            if (Crc32(typeAndData) != BinaryPrimitives.ReadUInt32BigEndian(bytes[(position + 8 + (int)length)..]))
            {
                return false;
            }

            var type = typeAndData[..4];
            var data = typeAndData[4..];
            if (position == 8)
            {
                if (!type.SequenceEqual("IHDR"u8) || !IsPngHeader(data))
                {
                    return false;
                }

                needsPalette = data[9] == 3;
            }
            else if (type.SequenceEqual("IHDR"u8))
            {
                return false;
            }
            else if (type.SequenceEqual("PLTE"u8))
            {
                sawPalette = true;
            }
            else if (type.SequenceEqual("IDAT"u8))
            {
                if (needsPalette && !sawPalette)
                {
                    return false;
                }

                // An empty IDAT is allowed, but some IDAT must hold the compressed image.
                sawData |= data.Length > 0;
            }
            else if (type.SequenceEqual("IEND"u8))
            {
                return sawData;
            }

            position += 12 + (int)length;
        }

        return false;
    }

    private static bool IsPngHeader(ReadOnlySpan<byte> data)
    {
        if (data.Length != 13)
        {
            return false;
        }

        uint width = BinaryPrimitives.ReadUInt32BigEndian(data), height = BinaryPrimitives.ReadUInt32BigEndian(data[4..]);
        var depth = data[8];
        var validDepth = data[9] switch
        {
            0 => depth is 1 or 2 or 4 or 8 or 16,
            3 => depth is 1 or 2 or 4 or 8,
            2 or 4 or 6 => depth is 8 or 16,
            _ => false,
        };
        return width is > 0 and <= int.MaxValue && height is > 0 and <= int.MaxValue && validDepth && data[10] == 0 && data[11] == 0 && data[12] <= 1;
    }

    // JPEG: segments after SOI, a frame header before the first scan, each scan's entropy-coded data, then EOI.
    // Anything after EOI (some cameras append data) is ignored.
    private static bool IsJpeg(ReadOnlySpan<byte> bytes)
    {
        if (!bytes.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xD8]))
        {
            return false;
        }

        var position = 2;
        var sawFrame = false;
        var sawScan = false;
        while (true)
        {
            if (position >= bytes.Length || bytes[position] != 0xFF)
            {
                return false;
            }

            // Any number of 0xFF fill bytes may come before a marker's code.
            while (position < bytes.Length && bytes[position] == 0xFF)
            {
                position++;
            }

            if (position >= bytes.Length)
            {
                return false;
            }

            var marker = bytes[position++];
            if (marker == 0xD9)
            {
                return sawScan;
            }

            if (marker is 0x01 or (>= 0xD0 and <= 0xD7))
            {
                continue;
            }

            if (marker is 0x00 or 0xD8 || position > bytes.Length - 2)
            {
                return false;
            }

            var length = BinaryPrimitives.ReadUInt16BigEndian(bytes[position..]);
            if (length < 2 || length > bytes.Length - position)
            {
                return false;
            }

            var segment = bytes.Slice(position + 2, length - 2);
            position += length;
            if (marker is >= 0xC0 and <= 0xCF and not (0xC4 or 0xC8 or 0xCC))
            {
                if (!IsJpegFrameHeader(segment))
                {
                    return false;
                }

                sawFrame = true;
            }
            else if (marker == 0xDA)
            {
                if (!sawFrame || segment.Length < 6 || segment[0] is 0 or > 4 || segment.Length != 4 + (2 * segment[0]) ||
                    !SkipEntropyCodedData(bytes, ref position))
                {
                    return false;
                }

                sawScan = true;
            }
        }
    }

    private static bool IsJpegFrameHeader(ReadOnlySpan<byte> segment) =>
        segment.Length >= 9 && segment[0] > 0 &&
        BinaryPrimitives.ReadUInt16BigEndian(segment[1..]) > 0 && BinaryPrimitives.ReadUInt16BigEndian(segment[3..]) > 0 &&
        segment[5] > 0 && segment.Length == 6 + (3 * segment[5]);

    // Moves to the next marker after a scan: 0xFF00 is an escaped data byte and restart markers belong to the scan.
    // The scan must hold some data; fill bytes and restart markers alone don't count.
    private static bool SkipEntropyCodedData(ReadOnlySpan<byte> bytes, ref int position)
    {
        var sawData = false;
        while (true)
        {
            var next = bytes[position..].IndexOf((byte)0xFF);
            if (next < 0 || position + next + 1 >= bytes.Length)
            {
                return false;
            }

            sawData |= next > 0;
            position += next;
            var following = bytes[position + 1];
            if (following is 0x00 or (>= 0xD0 and <= 0xD7))
            {
                sawData |= following == 0x00;
                position += 2;
            }
            else if (following == 0xFF)
            {
                position++;
            }
            else
            {
                return sawData;
            }
        }
    }

    // GIF: header, screen descriptor and color table, then extensions and images up to the trailer.
    private static bool IsGif(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 14 || !(bytes[..6].SequenceEqual("GIF87a"u8) || bytes[..6].SequenceEqual("GIF89a"u8)) ||
            BinaryPrimitives.ReadUInt16LittleEndian(bytes[6..]) == 0 || BinaryPrimitives.ReadUInt16LittleEndian(bytes[8..]) == 0)
        {
            return false;
        }

        var position = 13 + GifColorTableBytes(bytes[10]);
        var sawImage = false;
        while (position < bytes.Length)
        {
            switch (bytes[position++])
            {
                case 0x3B:
                    return sawImage;
                case 0x21:
                    // The extension's label, then its data.
                    position++;
                    if (!SkipGifSubBlocks(bytes, ref position, out _))
                    {
                        return false;
                    }

                    break;
                case 0x2C:
                    if (position > bytes.Length - 9 ||
                        BinaryPrimitives.ReadUInt16LittleEndian(bytes[(position + 4)..]) == 0 || BinaryPrimitives.ReadUInt16LittleEndian(bytes[(position + 6)..]) == 0)
                    {
                        return false;
                    }

                    position += 9 + GifColorTableBytes(bytes[position + 8]);
                    // The LZW minimum code size, then the compressed data.
                    if (position >= bytes.Length || bytes[position] is 0 or > 11)
                    {
                        return false;
                    }

                    position++;
                    if (!SkipGifSubBlocks(bytes, ref position, out var hasData) || !hasData)
                    {
                        return false;
                    }

                    sawImage = true;
                    break;
                default:
                    return false;
            }
        }

        return false;
    }

    private static int GifColorTableBytes(byte flags) => (flags & 0x80) != 0 ? 3 << ((flags & 0x07) + 1) : 0;

    private static bool SkipGifSubBlocks(ReadOnlySpan<byte> bytes, ref int position, out bool hasData)
    {
        hasData = false;
        while (position < bytes.Length)
        {
            var size = bytes[position++];
            if (size == 0)
            {
                return true;
            }

            hasData = true;
            position += size;
        }

        return false;
    }

    // WebP: a RIFF container that fits in the file and holds a VP8 or VP8L image, directly or in animation frames.
    private static bool IsWebp(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 20 || !bytes.StartsWith("RIFF"u8) || !bytes[8..].StartsWith("WEBP"u8))
        {
            return false;
        }

        var size = BinaryPrimitives.ReadUInt32LittleEndian(bytes[4..]);
        return size >= 12 && size <= (uint)(bytes.Length - 8) && HasWebpImage(bytes[12..(8 + (int)size)], topLevel: true);
    }

    private static bool HasWebpImage(ReadOnlySpan<byte> chunks, bool topLevel)
    {
        var position = 0;
        var sawImage = false;
        while (position <= chunks.Length - 8)
        {
            var type = chunks.Slice(position, 4);
            var size = BinaryPrimitives.ReadUInt32LittleEndian(chunks[(position + 4)..]);
            if (size > (uint)(chunks.Length - position - 8))
            {
                return false;
            }

            var data = chunks.Slice(position + 8, (int)size);
            if (type.SequenceEqual("VP8 "u8) || type.SequenceEqual("VP8L"u8))
            {
                if (!(type[3] == (byte)' ' ? IsVp8(data) : IsVp8L(data)))
                {
                    return false;
                }

                sawImage = true;
            }
            else if (topLevel && position == 0 && type.SequenceEqual("VP8X"u8))
            {
                if (data.Length < 10)
                {
                    return false;
                }
            }
            else if (topLevel && type.SequenceEqual("ANMF"u8))
            {
                if (data.Length < 16 || !HasWebpImage(data[16..], topLevel: false))
                {
                    return false;
                }

                sawImage = true;
            }
            else if (topLevel && position == 0)
            {
                return false;
            }

            // Chunks are padded to an even size.
            position += 8 + (int)size + (int)(size & 1);
        }

        return sawImage;
    }

    // A key frame: its tag, the start code 9D 01 2A, then a width and height of at least one pixel, and a first
    // partition that isn't empty and fits in the chunk.
    private static bool IsVp8(ReadOnlySpan<byte> data) =>
        data.Length >= 10 && (data[0] & 1) == 0 && data[3] == 0x9D && data[4] == 0x01 && data[5] == 0x2A &&
        (BinaryPrimitives.ReadUInt16LittleEndian(data[6..]) & 0x3FFF) > 0 && (BinaryPrimitives.ReadUInt16LittleEndian(data[8..]) & 0x3FFF) > 0 &&
        (uint)((data[0] | (data[1] << 8) | (data[2] << 16)) >> 5) is var firstPartition && firstPartition > 0 && firstPartition <= (uint)(data.Length - 10);

    // The signature byte, then 14-bit width and height, an alpha bit and a version that must be 0, then the image's bits.
    private static bool IsVp8L(ReadOnlySpan<byte> data) =>
        data.Length > 5 && data[0] == 0x2F && BinaryPrimitives.ReadUInt32LittleEndian(data[1..]) >> 29 == 0;

    private static uint Crc32(ReadOnlySpan<byte> bytes)
    {
        var crc = 0xFFFFFFFFu;
        foreach (var b in bytes)
        {
            crc = CrcTable[(crc ^ b) & 0xFF] ^ (crc >> 8);
        }

        return ~crc;
    }

    private static uint[] BuildCrcTable()
    {
        var table = new uint[256];
        for (var n = 0u; n < 256; n++)
        {
            var c = n;
            for (var k = 0; k < 8; k++)
            {
                c = (c & 1) != 0 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            }

            table[n] = c;
        }

        return table;
    }
}
