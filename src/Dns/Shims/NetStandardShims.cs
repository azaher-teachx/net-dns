#if NETSTANDARD2_0
using System.Buffers;
using System.Collections.Concurrent;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

// ReSharper disable once CheckNamespace
namespace System
{
    /// <summary>
    /// UInt128 is not in netstandard2.0; provide a compatible public shape for RecentMessages.GetId.
    /// </summary>
    [StructLayout(LayoutKind.Sequential)]
    public readonly struct UInt128 : IEquatable<UInt128>
    {
        private readonly ulong _lower;
        private readonly ulong _upper;

        public UInt128(ulong upper, ulong lower)
        {
            _upper = upper;
            _lower = lower;
        }

        public bool Equals(UInt128 other) => _lower == other._lower && _upper == other._upper;

        public override bool Equals(object? obj) => obj is UInt128 other && Equals(other);

        public override int GetHashCode() => HashCode.Combine(_lower, _upper);

        public static bool operator ==(UInt128 left, UInt128 right) => left.Equals(right);

        public static bool operator !=(UInt128 left, UInt128 right) => !left.Equals(right);
    }
}

// ReSharper disable once CheckNamespace
namespace System.Text
{
    internal static class Ascii
    {
        public static bool IsValid(ReadOnlySpan<char> value)
        {
            foreach (var c in value)
            {
                if (c > 0x7F)
                    return false;
            }

            return true;
        }

        public static bool IsValid(ReadOnlySpan<byte> value)
        {
            foreach (var b in value)
            {
                if (b > 0x7F)
                    return false;
            }

            return true;
        }
    }
}

namespace Makaretu.Dns.Shims
{
    internal static class SpanCharExtensions
    {
        public static bool Contains(this ReadOnlySpan<char> span, char value)
        {
            foreach (var c in span)
            {
                if (c == value)
                    return true;
            }

            return false;
        }

        public static bool EndsWith(this ReadOnlySpan<char> span, char value)
            => span.Length > 0 && span[span.Length - 1] == value;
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

    internal static class ShaHash
    {
        public const int Sha1HashSizeInBytes = 20;

        public static byte[] HashStream(Func<HashAlgorithm> factory, Stream stream)
        {
            using var algorithm = factory();
            return algorithm.ComputeHash(stream);
        }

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

    internal static class StringCreate
    {
        public static string Create<TState>(int length, TState state, SpanAction<char, TState> action)
        {
            if (length == 0)
                return string.Empty;

            var chars = ArrayPool<char>.Shared.Rent(length);
            try
            {
                action(chars.AsSpan(0, length), state);
                return new string(chars, 0, length);
            }
            finally
            {
                ArrayPool<char>.Shared.Return(chars);
            }
        }
    }

    internal delegate void SpanAction<T, in TArg>(Span<T> span, TArg arg);

    internal static class EncodingSpanExtensions
    {
        public static int GetBytes(this Encoding encoding, string chars, Span<byte> bytes)
            => GetBytes(encoding, chars.AsSpan(), bytes);

        public static int GetBytes(this Encoding encoding, ReadOnlySpan<char> chars, Span<byte> bytes)
        {
            if (chars.IsEmpty)
                return 0;

            var charArray = ArrayPool<char>.Shared.Rent(chars.Length);
            var byteArray = ArrayPool<byte>.Shared.Rent(Math.Max(bytes.Length, 1));
            try
            {
                chars.CopyTo(charArray);
                var count = encoding.GetBytes(charArray, 0, chars.Length, byteArray, 0);
                byteArray.AsSpan(0, count).CopyTo(bytes);
                return count;
            }
            finally
            {
                ArrayPool<char>.Shared.Return(charArray);
                ArrayPool<byte>.Shared.Return(byteArray);
            }
        }

        public static int GetByteCount(this Encoding encoding, ReadOnlySpan<char> chars)
        {
            if (chars.IsEmpty)
                return 0;

            var charArray = ArrayPool<char>.Shared.Rent(chars.Length);
            try
            {
                chars.CopyTo(charArray);
                return encoding.GetByteCount(charArray, 0, chars.Length);
            }
            finally
            {
                ArrayPool<char>.Shared.Return(charArray);
            }
        }

        public static string GetString(this Encoding encoding, ReadOnlySpan<byte> bytes)
        {
            if (bytes.IsEmpty)
                return string.Empty;

            var rented = ArrayPool<byte>.Shared.Rent(bytes.Length);
            try
            {
                bytes.CopyTo(rented);
                return encoding.GetString(rented, 0, bytes.Length);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    internal static class TextWriterSpanExtensions
    {
        public static void Write(this TextWriter writer, ReadOnlySpan<char> value)
        {
            if (value.IsEmpty)
                return;

            var rented = ArrayPool<char>.Shared.Rent(value.Length);
            try
            {
                value.CopyTo(rented);
                writer.Write(rented, 0, value.Length);
            }
            finally
            {
                ArrayPool<char>.Shared.Return(rented);
            }
        }

        public static void WriteLine(this TextWriter writer, ReadOnlySpan<char> value)
        {
            writer.Write(value);
            writer.WriteLine();
        }
    }

    internal static class StreamSpanExtensions
    {
        public static void Write(this Stream stream, ReadOnlySpan<byte> buffer)
        {
            if (buffer.IsEmpty)
                return;

            var rented = ArrayPool<byte>.Shared.Rent(buffer.Length);
            try
            {
                buffer.CopyTo(rented);
                stream.Write(rented, 0, buffer.Length);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }

        public static void ReadExactly(this Stream stream, byte[] buffer)
            => ReadExactly(stream, buffer.AsSpan());

        public static void ReadExactly(this Stream stream, Span<byte> buffer)
        {
            var total = 0;
            var rented = ArrayPool<byte>.Shared.Rent(buffer.Length);
            try
            {
                while (total < buffer.Length)
                {
                    var read = stream.Read(rented, total, buffer.Length - total);
                    if (read == 0)
                        throw new EndOfStreamException();

                    total += read;
                }

                rented.AsSpan(0, buffer.Length).CopyTo(buffer);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    internal static class ConvertSpanExtensions
    {
        public static string ToBase64String(ReadOnlySpan<byte> value)
        {
            if (value.IsEmpty)
                return string.Empty;

            var rented = ArrayPool<byte>.Shared.Rent(value.Length);
            try
            {
                value.CopyTo(rented);
                return Convert.ToBase64String(rented, 0, value.Length);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    internal static class ParseExtensions
    {
        public static ushort ParseUInt16(ReadOnlySpan<char> s, CultureInfo culture)
            => ushort.Parse(s.ToString(), culture);
    }

    internal static class ConcurrentDictionaryExtensions
    {
        public static bool TryAdd<TKey, TValue>(this ConcurrentDictionary<TKey, TValue> dictionary, TKey key, TValue value)
            where TKey : notnull
        {
            var added = false;
            dictionary.AddOrUpdate(
                key,
                _ =>
                {
                    added = true;
                    return value;
                },
                (_, existing) => existing);
            return added;
        }
    }

    internal static class ExceptionThrowHelpers
    {
        public static void ThrowIfLessThanOrEqual(TimeSpan value, TimeSpan other, string? paramName = null)
        {
            if (value <= other)
                throw new ArgumentOutOfRangeException(paramName ?? nameof(value), value, null);
        }

        public static void ThrowIfDisposed(bool condition, object instance)
        {
            if (condition)
                throw new ObjectDisposedException(instance?.GetType().FullName);
        }
    }

    /// <summary>PeriodicTimer is not available on netstandard2.0.</summary>
    internal sealed class PeriodicTimer : IDisposable
    {
        private readonly TimeSpan _period;
        private bool _disposed;

        public PeriodicTimer(TimeSpan period)
        {
            if (period <= TimeSpan.Zero)
                throw new ArgumentOutOfRangeException(nameof(period));

            _period = period;
        }

        public async ValueTask<bool> WaitForNextTickAsync(CancellationToken cancellationToken = default)
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(PeriodicTimer));

            try
            {
                await Task.Delay(_period, cancellationToken).ConfigureAwait(false);
                return !_disposed;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return false;
            }
        }

        public void Dispose() => _disposed = true;
    }
}
#endif
