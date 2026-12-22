namespace Makaretu.Dns;

/// <summary>
/// DateTimeOffset.UnixEpoch is not available on netstandard2.0.
/// </summary>
internal static class DnsTime
{
    public static readonly DateTimeOffset UnixEpoch = new(1970, 1, 1, 0, 0, 0, TimeSpan.Zero);
}
