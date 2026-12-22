using System.Net;
using System.Text;
#if NETSTANDARD2_0
using Makaretu.Dns.Shims;
#endif

namespace Makaretu.Dns;

/// <summary>
///   Methods to read DNS wire formatted data items.
/// </summary>
public class WireReader
{
    private readonly Stream _stream;
    private readonly Dictionary<int, List<string>> _names = new();

    /// <summary>
    ///   The reader relative position within the stream.
    /// </summary>
    public int Position { get; private set; }

    /// <summary>
    ///   Creates a new instance of the <see cref="WireReader"/> on the
    ///   specified <see cref="Stream"/>.
    /// </summary>
    /// <param name="stream">
    ///   The source for data items.
    /// </param>
    public WireReader(Stream stream) => _stream = stream;

    /// <summary>
    ///   Read a byte.
    /// </summary>
    /// <returns>
    ///   The next byte in the stream.
    /// </returns>
    /// <exception cref="EndOfStreamException">
    ///   When no more data is available.
    /// </exception>
    public byte ReadByte()
    {
        var value = _stream.ReadByte();

        if (value < 0)
            throw new EndOfStreamException();

        ++Position;
        return (byte)value;
    }

    /// <summary>
    ///   Read the specified number of bytes.
    /// </summary>
    /// <param name="length">
    ///   The number of bytes to read.
    /// </param>
    /// <returns>
    ///   The next <paramref name="length"/> bytes in the stream.
    /// </returns>
    /// <exception cref="EndOfStreamException">
    ///   When no more data is available.
    /// </exception>
    /// <exception cref="InvalidDataException">
    ///   When <paramref name="length"/> is negative. This happens when a preceding
    ///   variable-length field (e.g. a compressed domain name) in the same RDATA read
    ///   more bytes than the record's declared length allowed for.
    /// </exception>
    public byte[] ReadBytes(int length)
    {
        if (length < 0)
            throw new InvalidDataException($"Cannot read a negative number of bytes ({length}); the data is likely truncated or malformed.");

        var buffer = new byte[length];
        _stream.ReadExactly(buffer);
        Position += length;
        return buffer;
    }

    /// <summary>
    ///   Read the bytes with a byte length prefix.
    /// </summary>
    /// <returns>
    ///   The next N bytes.
    /// </returns>
    public byte[] ReadByteLengthPrefixedBytes()
    {
        int length = ReadByte();
        return ReadBytes(length);
    }

    /// <summary>
    ///   Read the bytes with an uint16 length prefix.
    /// </summary>
    /// <returns>
    ///   The next N bytes.
    /// </returns>
    public byte[] ReadUInt16LengthPrefixedBytes()
    {
        int length = ReadUInt16();
        return ReadBytes(length);
    }

    /// <summary>
    ///   Read an unsigned short.
    /// </summary>
    /// <returns>
    ///   The two byte big-endian (network byte order) value as an unsigned short.
    /// </returns>
    /// <exception cref="EndOfStreamException">
    ///   When no more data is available.
    /// </exception>
    public ushort ReadUInt16()
    {
        int value = ReadByte();
        value = value << 8 | ReadByte();
        return (ushort)value;
    }

    /// <summary>
    ///   Read an unsigned int.
    /// </summary>
    /// <returns>
    ///   The four byte big-endian (network byte order) value as an unsigned int.
    /// </returns>
    /// <exception cref="EndOfStreamException">
    ///   When no more data is available.
    /// </exception>
    public uint ReadUInt32()
    {
        int value = ReadByte();
        value = value << 8 | ReadByte();
        value = value << 8 | ReadByte();
        value = value << 8 | ReadByte();
        return (uint)value;
    }

    /// <summary>
    ///   Read an unsigned long from 48 bits.
    /// </summary>
    /// <returns>
    ///   The six byte big-endian (network byte order) value as an unsigned long.
    /// </returns>
    /// <exception cref="EndOfStreamException">
    ///   When no more data is available.
    /// </exception>
    public ulong ReadUInt48()
    {
        ulong value = ReadByte();
        value = value << 8 | ReadByte();
        value = value << 8 | ReadByte();
        value = value << 8 | ReadByte();
        value = value << 8 | ReadByte();
        value = value << 8 | ReadByte();
        return value;
    }

    /// <summary>
    ///   Read a domain name.
    /// </summary>
    /// <returns>
    ///   The domain name.
    /// </returns>
    /// <exception cref="EndOfStreamException">
    ///   When no more data is available.
    /// </exception>
    /// <exception cref="InvalidDataException">
    ///   Only ASCII characters are allowed.
    /// </exception>
    /// <remarks>
    ///   A domain name is represented as a sequence of labels, where
    ///   each label consists of a length octet followed by that
    ///   number of octets. The domain name terminates with the
    ///   zero length octet for the null label of the root.
    ///   <note>
    ///   Compressed domain names are also supported.
    ///   </note>
    /// </remarks>
    public DomainName ReadDomainName()
    {
        var labels = ReadLabels();
        return new DomainName(labels.ToArray());
    }

    private List<string> ReadLabels()
    {
        var pointer = Position;
        var length = ReadByte();

        // Do we have a compressed pointer?
        if ((length & 0xC0) == 0xC0)
        {
            var cpointer = (length ^ 0xC0) << 8 | ReadByte();
            if (!_names.TryGetValue(cpointer, out var cname))
                throw new InvalidDataException($"Compression pointer at position {pointer} refers to an unknown position {cpointer}.");
            _names[pointer] = cname;
            return cname;
        }

        var labels = new List<string>();
        // End of labels?
        if (length == 0)
            return labels;

        // Read current label and remaining labels.
        // The length byte is below 0xC0 here, so the label always fits the buffer.
        Span<byte> buffer = stackalloc byte[byte.MaxValue];
        var labelBytes = buffer[..length];
        _stream.ReadExactly(labelBytes);
        Position += length;
        labels.Add(Encoding.UTF8.GetString(labelBytes));
        labels.AddRange(ReadLabels());

        // Add to compressed names.
        _names[pointer] = labels;

        return labels;
    }

    /// <summary>
    ///   Read a string.
    /// </summary>
    /// <remarks>
    ///   Strings are encoded in ASCII with a length prefixed byte.
    /// </remarks>
    /// <returns>
    ///   The string.
    /// </returns>
    /// <exception cref="EndOfStreamException">
    ///   When no more data is available.
    /// </exception>
    /// <exception cref="InvalidDataException">
    ///   Only ASCII characters are allowed.
    /// </exception>
    public string ReadString()
    {
        var bytes = ReadByteLengthPrefixedBytes();
        return !Ascii.IsValid(bytes)
            ? throw new InvalidDataException("Only ASCII characters are allowed.")
            : Encoding.ASCII.GetString(bytes);
    }

    /// <summary>
    ///   Read a string.
    /// </summary>
    /// <remarks>
    ///   Strings are encoded in UTF8 with a length prefixed byte.
    /// </remarks>
    /// <returns>
    ///   The string.
    /// </returns>
    /// <exception cref="EndOfStreamException">
    ///   When no more data is available.
    /// </exception>
    public string ReadUTF8String() => Encoding.UTF8.GetString(ReadByteLengthPrefixedBytes());

    /// <summary>
    ///   Read a string of a given length.
    /// </summary>
    /// <remarks>
    ///   Strings are encoded in UTF8.
    /// </remarks>
    /// <returns>
    ///   The string.
    /// </returns>
    /// <exception cref="EndOfStreamException">
    ///   When no more data is available.
    /// </exception>
    public string ReadUTF8String(int length) => length == 0 ? string.Empty : Encoding.UTF8.GetString(ReadBytes(length));

    /// <summary>
    ///   Read a time span (interval) with 16-bits.
    /// </summary>
    /// <returns>
    ///   A <see cref="TimeSpan"/> with second resolution.
    /// </returns>
    /// <exception cref="EndOfStreamException">
    ///   When no more data is available.
    /// </exception>
    /// <remarks>
    ///   The interval is represented as the number of seconds in two bytes.
    /// </remarks>
    public TimeSpan ReadTimeSpan16() => TimeSpan.FromSeconds(ReadUInt16());

    /// <summary>
    ///   Read a time span (interval) with 32-bits.
    /// </summary>
    /// <returns>
    ///   A <see cref="TimeSpan"/> with second resolution.
    /// </returns>
    /// <exception cref="EndOfStreamException">
    ///   When no more data is available.
    /// </exception>
    /// <remarks>
    ///   The interval is represented as the number of seconds in four bytes.
    /// </remarks>
    public TimeSpan ReadTimeSpan32() => TimeSpan.FromSeconds(ReadUInt32());

    /// <summary>
    ///   Read an Internet address.
    /// </summary>
    /// <returns>
    ///   An <see cref="IPAddress"/>.
    /// </returns>
    /// <exception cref="EndOfStreamException">
    ///   When no more data is available.
    /// </exception>
    /// <remarks>
    ///   Use a <paramref name="length"/> of 4 to read an IPv4 address and
    ///   16 to read an IPv6 address.
    /// </remarks>
    public IPAddress ReadIPAddress(int length = 4)
    {
        var address = ReadBytes(length);
        return new IPAddress(address);
    }

    /// <summary>
    ///   Reads a bitmap.
    /// </summary>
    /// <returns>
    ///   The sequence of values encoded by the bitmap.
    /// </returns>
    /// <remarks>
    ///   <see href="https://tools.ietf.org/html/rfc3845#section-2.1.2"/> for the
    ///   encoding details.
    /// </remarks>
    public List<ushort> ReadBitmap()
    {
        var values = new List<ushort>();
        var block = ReadByte();
        var length = ReadByte();
        var offset = block * 256;

        for (var i = 0; i < length; ++i, offset += 8)
        {
            var bits = ReadByte();
            for (var bit = 0; bit < 8; ++bit)
            {
                if ((bits & (1 << Math.Abs(bit - 7))) != 0)
                    values.Add((ushort)(offset + bit));
            }
        }

        return values;
    }

    /// <summary>
    ///   Read a <see cref="DateTime"/> that is represented in
    ///   seconds (32 bits) from the Unix epoch. 
    /// </summary>
    /// <returns>
    ///   A <see cref="DateTime"/> in <see cref="DateTimeKind.Utc"/>.
    /// </returns>
    /// <exception cref="EndOfStreamException">
    ///   When no more data is available.
    /// </exception>
    public DateTime ReadDateTime32()
    {
        var seconds = ReadUInt32();
        return DnsTime.UnixEpoch.UtcDateTime.AddSeconds(seconds);
    }

    /// <summary>
    ///   Read a <see cref="DateTime"/> that is represented in
    ///   seconds (48 bits) from the Unix epoch. 
    /// </summary>
    /// <returns>
    ///   A <see cref="DateTime"/> in <see cref="DateTimeKind.Utc"/>.
    /// </returns>
    /// <exception cref="EndOfStreamException">
    ///   When no more data is available.
    /// </exception>
    public DateTime ReadDateTime48()
    {
        var seconds = ReadUInt48();
        return DnsTime.UnixEpoch.UtcDateTime.AddSeconds(seconds);
    }
}
