#if NETSTANDARD2_0
using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Makaretu.Dns.Shims
{
    internal static class OperatingSystem
    {
        public static bool IsWindows() =>
            RuntimeInformation.IsOSPlatform(OSPlatform.Windows);
    }

    internal static class RandomShared
    {
        private static readonly Random Instance = new();

        public static int Next(int minValue, int maxValue)
        {
            lock (Instance)
                return Instance.Next(minValue, maxValue);
        }
    }

    internal static class ShaHash
    {
        public const int Sha1HashSizeInBytes = 20;

        public static int Sha1HashData(ReadOnlySpan<byte> source, Span<byte> destination)
        {
            byte[] rented = source.Length == 0 ? Array.Empty<byte>() : ArrayPool<byte>.Shared.Rent(source.Length);
            try
            {
                if (source.Length > 0)
                    source.CopyTo(rented);

                using var algorithm = SHA1.Create();
                var hash = algorithm.ComputeHash(rented, 0, source.Length);
                hash.CopyTo(destination);
                return hash.Length;
            }
            finally
            {
                if (source.Length > 0)
                    ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    internal static class BinaryPrimitivesEx
    {
        public static UInt128 ReadUInt128LittleEndian(ReadOnlySpan<byte> source)
        {
            if (source.Length < 16)
                throw new ArgumentOutOfRangeException(nameof(source));

            var lower = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(source);
            var upper = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(source.Slice(8));
            return new UInt128(upper, lower);
        }
    }

    internal static class UdpClientExtensions
    {
        public static Task<int> SendAsync(this UdpClient client, byte[] datagram, IPEndPoint endPoint, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            // netstandard2.0 has no cancelable SendAsync overload; honor cancellation before/after.
            var task = client.SendAsync(datagram, datagram.Length, endPoint);
            if (!cancellationToken.CanBeCanceled)
                return task;

            return Wrap(task, cancellationToken);

            static async Task<int> Wrap(Task<int> sendTask, CancellationToken token)
            {
                var completed = await Task.WhenAny(sendTask, Task.Delay(Timeout.Infinite, token)).ConfigureAwait(false);
                if (completed != sendTask)
                {
                    token.ThrowIfCancellationRequested();
                }

                return await sendTask.ConfigureAwait(false);
            }
        }

        public static Task<UdpReceiveResult> ReceiveAsync(this UdpClient client, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var task = client.ReceiveAsync();
            if (!cancellationToken.CanBeCanceled)
                return task;

            return Wrap(task, cancellationToken);

            static async Task<UdpReceiveResult> Wrap(Task<UdpReceiveResult> receiveTask, CancellationToken token)
            {
                var completed = await Task.WhenAny(receiveTask, Task.Delay(Timeout.Infinite, token)).ConfigureAwait(false);
                if (completed != receiveTask)
                {
                    token.ThrowIfCancellationRequested();
                }

                return await receiveTask.ConfigureAwait(false);
            }
        }
    }
}
#endif
