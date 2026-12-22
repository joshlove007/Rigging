using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Rigging.Agent.Channel;

/// <summary>
/// The few libc calls the agent needs to check its state files without following links (Linux only): the BCL can't
/// tell who owns a file. <c>statx</c>'s layout is the same on every Linux architecture, unlike <c>struct stat</c>.
/// </summary>
internal static class UnixFiles
{
    public enum Kind { Missing, File, Directory, Link, Other }

    /// <summary>What <c>lstat</c> says about a path: its type, owner and permission bits.</summary>
    public readonly record struct Entry(Kind Kind, uint Uid, UnixFileMode Mode);

    private const int AtFdCwd = -100;
    private const int AtSymlinkNoFollow = 0x100;
    private const uint StatxTypeModeUid = 0x1 | 0x2 | 0x8;
    private const int ENOENT = 2;
    private const int ENOTDIR = 20;
    private const int ELOOP = 40;

    // These open() flags are the same on x86, x86-64, arm and arm64. O_NOFOLLOW isn't: see NoFollowFlag.
    private const int OWriteOnly = 0x1;
    private const int OCreate = 0x40;
    private const int OAppend = 0x400;
    private const int OCloseOnExec = 0x80000;

    public static uint EffectiveUid() => geteuid();

    /// <summary>The entry itself, not what a link points to. <see cref="Kind.Missing"/> when there's nothing there.</summary>
    public static Entry Lstat(string path)
    {
        if (statx(AtFdCwd, path, AtSymlinkNoFollow, StatxTypeModeUid, out var result) != 0)
        {
            var errno = Marshal.GetLastPInvokeError();
            return errno is ENOENT or ENOTDIR
                ? new Entry(Kind.Missing, 0, 0)
                : throw new IOException($"Couldn't check {path} (errno {errno}).");
        }

        var kind = (result.Mode & 0xF000) switch
        {
            0x8000 => Kind.File,
            0x4000 => Kind.Directory,
            0xA000 => Kind.Link,
            _ => Kind.Other,
        };
        return new Entry(kind, result.Uid, (UnixFileMode)(result.Mode & 0xFFF));
    }

    /// <summary>Opens a file for appending, creating it owner-only, and fails rather than follow a symbolic link.</summary>
    public static FileStream AppendNoFollow(string path)
    {
        var flags = OWriteOnly | OCreate | OAppend | NoFollowFlag(RuntimeInformation.ProcessArchitecture) | OCloseOnExec;
        var fd = open(path, flags, 0b110_000_000);
        if (fd < 0)
        {
            var errno = Marshal.GetLastPInvokeError();
            throw new IOException(errno == ELOOP
                ? $"{path} is a symbolic link."
                : $"Couldn't open {path} (errno {errno}).");
        }

        return new FileStream(new SafeFileHandle(fd, ownsHandle: true), FileAccess.Write);
    }

    /// <summary>
    /// Linux's O_NOFOLLOW for an architecture: 0x8000 (octal 0100000) on arm and arm64, 0x20000 (octal 0400000) on x86
    /// and x86-64. On arm64, 0x20000 is O_LARGEFILE, so guessing would silently follow links.
    /// </summary>
    /// <exception cref="PlatformNotSupportedException">Any other architecture: refuse rather than guess.</exception>
    internal static int NoFollowFlag(Architecture architecture) => architecture switch
    {
        Architecture.Arm64 or Architecture.Arm => 0x8000,
        Architecture.X64 or Architecture.X86 => 0x20000,
        _ => throw new PlatformNotSupportedException(
            $"The agent doesn't know O_NOFOLLOW on {architecture}, so it won't open its journal there."),
    };

    [StructLayout(LayoutKind.Sequential, Size = 256)]
    private struct Statx
    {
        public uint Mask;
        public uint BlockSize;
        public ulong Attributes;
        public uint Links;
        public uint Uid;
        public uint Gid;
        public ushort Mode;
    }

    [DllImport("libc", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int statx(
        int dirfd, [MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags, uint mask, out Statx result);

    [DllImport("libc", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int open([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags, uint mode);

    [DllImport("libc")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern uint geteuid();
}
