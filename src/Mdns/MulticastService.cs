using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

using Microsoft.Extensions.Logging;
#if NETSTANDARD2_0
using OperatingSystem = Makaretu.Dns.Shims.OperatingSystem;
#endif

namespace Makaretu.Dns;

/// <summary>
///   Muticast Domain Name Service.
/// </summary>
/// <remarks>
///   Sends and receives DNS queries and answers via the multicast mechanism
///   defined in <see href="https://tools.ietf.org/html/rfc6762"/>.
///   <para>
///   Use <see cref="Start"/> to start listening for multicast messages.
///   One of the events, <see cref="QueryReceived"/> or <see cref="AnswerReceived"/>, is
///   raised when a <see cref="Message"/> is received.
///   </para>
/// </remarks>
public class MulticastService : IMulticastService
{
    // IP header (20 bytes for IPv4; 40 bytes for IPv6) and the UDP header(8 bytes).
    private const int PacketOverhead = 48;
    private const int MaxDatagramSize = Message.MaxLength;

    private static readonly TimeSpan MaxLegacyUnicastTtl = TimeSpan.FromSeconds(10);

    private readonly ILogger<MulticastService>? _logger;
    private int _maxPacketSize;

    /// <summary>
    /// When this bit is set in a question, it indicates that the querier is willing to accept unicast replies in response to this specific query,
    /// as well as the usual multicast responses.
    /// </summary>
    public const int UnicastResponseBit = 0x8000;

    /// <summary>
    /// If the record is one that has been verified unique, the host sets the most significant bit of the rrclass field of the resource record.
    /// This bit, the cache-flush bit, tells neighboring hosts that this is not a shared record type.
    /// </summary>
    public const int CacheFlushBit = 0x8000;

    /// <summary>
    ///   Recently sent messages.
    /// </summary>
    private readonly RecentMessages _sentMessages = new();

    /// <summary>
    ///   Recently received messages.
    /// </summary>
    private readonly RecentMessages _receivedMessages = new();

    /// <summary>
    ///   The multicast client.
    /// </summary>
    /// <remarks>
    ///   Changed only while holding <see cref="_lock"/>. <see cref="SendAsync"/> reads it without the lock on purpose.
    ///   A send that runs at the same time as <see cref="Stop"/> or a new client can fail on some or all interfaces.
    ///   The error is caught and logged, and that message is lost. A new send of the same message within one second
    ///   is seen as a duplicate and dropped.
    /// </remarks>
    private MulticastClient? _client;

    /// <summary>
    ///   Guards <see cref="_session"/>, <see cref="_client"/> changes and the network change handlers.
    /// </summary>
    private readonly object _lock = new();

    /// <summary>
    ///   The current session. <b>null</b> when the service is not started.
    /// </summary>
    /// <remarks>
    ///   Changed only while holding <see cref="_lock"/>. Read without the lock, so it is volatile.
    /// </remarks>
    private volatile Session? _session;

    private volatile bool _disposed;

    /// <summary>
    ///   1 when a scan for a network change is queued and has not started yet.
    /// </summary>
    private int _scanQueued;

    /// <summary>
    ///   Use to send unicast IPv4 answers.
    /// </summary>
    private readonly UdpClient? _unicastClientIp4;

    /// <summary>
    ///   Use to send unicast IPv6 answers.
    /// </summary>
    private readonly UdpClient? _unicastClientIp6;

    /// <summary>
    ///   Function used for listening filtered network interfaces.
    /// </summary>
    private readonly Func<IEnumerable<NetworkInterface>, IEnumerable<NetworkInterface>>? _networkInterfacesFilter;

    private readonly ILoggerFactory? _loggerFactory;

    /// <summary>
    ///   Raised when any local MDNS service sends a query.
    /// </summary>
    /// <value>
    ///   Contains the query <see cref="Message"/>.
    /// </value>
    /// <remarks>
    ///   Any exception throw by the event handler is simply logged and
    ///   then forgotten.
    /// </remarks>
    /// <seealso cref="SendQuery(Message)"/>
    public Func<MessageEventArgs, Task>? QueryReceived { get; set; }

    /// <summary>
    ///   Raised when any link-local MDNS service responds to a query.
    /// </summary>
    /// <value>
    ///   Contains the answer <see cref="Message"/>.
    /// </value>
    /// <remarks>
    ///   Any exception throw by the event handler is simply logged and
    ///   then forgotten.
    /// </remarks>
    public Func<MessageEventArgs, Task>? AnswerReceived { get; set; }

    /// <summary>
    ///   Raised when a DNS message is received that cannot be decoded.
    /// </summary>
    /// <value>
    ///   The DNS message as a byte array.
    /// </value>
    public Func<byte[], Task>? MalformedMessage { get; set; }

    /// <summary>
    ///   Raised when one or more network interfaces are discovered.
    /// </summary>
    /// <value>
    ///   Contains the network interface(s).
    /// </value>
    /// <remarks>
    ///   Can be called on a thread pool thread, and more than one call can run at the same time.
    ///   <see cref="Start"/> reports all network interfaces again and raises this event again.
    ///   So a handler that calls <see cref="Start"/> must call <see cref="Stop"/> first and must not set itself again,
    ///   or it is called again without end.
    ///   Exceptions thrown by the handler are logged and then ignored.
    ///   A call that started before <see cref="Stop"/> can still run after <see cref="Stop"/> returns.
    /// </remarks>
    public Func<NetworkInterfaceEventArgs, Task>? NetworkInterfaceDiscovered { get; set; }

    /// <summary>
    ///   Create a new instance of the <see cref="MulticastService"/> class.
    /// </summary>
    /// <param name="filter">
    ///   Multicast listener will be bound to result of filtering function.
    ///   Can be called on a thread pool thread while the service holds a lock.
    ///   It must not wait for other calls to this service.
    /// </param>
    /// <param name="loggerFactory">Optional logger factory.</param>
    public MulticastService(Func<IEnumerable<NetworkInterface>, IEnumerable<NetworkInterface>>? filter = null,
        ILoggerFactory? loggerFactory = null)
    {
        _logger = loggerFactory?.CreateLogger<MulticastService>();
        _networkInterfacesFilter = filter;
        _loggerFactory = loggerFactory;

        UseIpv4 = Socket.OSSupportsIPv4;
        if (UseIpv4)
            _unicastClientIp4 = new UdpClient(AddressFamily.InterNetwork);
        UseIpv6 = Socket.OSSupportsIPv6;
        if (UseIpv6)
            _unicastClientIp6 = new UdpClient(AddressFamily.InterNetworkV6);
        IgnoreDuplicateMessages = true;
    }

    /// <summary>
    ///   Send and receive on IPv4.
    /// </summary>
    /// <value>
    ///   Defaults to <b>true</b> if the OS supports it.
    /// </value>
    public bool UseIpv4 { get; set; }

    /// <summary>
    ///   Send and receive on IPv6.
    /// </summary>
    /// <value>
    ///   Defaults to <b>true</b> if the OS supports it.
    /// </value>
    public bool UseIpv6 { get; set; }

    /// <summary>
    ///   Determines if received messages are checked for duplicates.
    /// </summary>
    /// <value>
    ///   <b>true</b> to ignore duplicate messages. Defaults to <b>true</b>.
    /// </value>
    /// <remarks>
    ///   When set, a message that has been received within the last second
    ///   will be ignored.
    /// </remarks>
    public bool IgnoreDuplicateMessages { get; set; }

    /// <summary>
    /// Determines whether loopback interfaces should be excluded when other network interfaces are available
    /// </summary>
    /// <value>
    /// <b>true</b> to always include loopback interfaces.
    /// <b>false</b> to only include loopback interfaces when no other interfaces exist.
    /// Defaults to <b>false</b>.
    /// </value>
    public static bool IncludeLoopbackInterfaces { get; set; }

    /// <summary>
    /// Allow answering queries in unicast. When multiple services are sharing a port this should be set to false, otherwise true.
    /// </summary>
    /// <b>true</b> to respond to unicast queries with unicast responses.
    /// <b>false</b> to always answer queries with unicast.
    /// Defaults to <b>true</b>.
    public static bool EnableUnicastAnswers { get; set; } = true;

    /// <summary>
    /// Per https://tools.ietf.org/html/rfc6762 section 10: All records containing
    /// Host in the record OR Rdata should have a default TTL of 2 mins
    /// </summary>
    public static readonly TimeSpan HostRecordTTL = TimeSpan.FromSeconds(120);
    /// <summary>
    /// Per https://tools.ietf.org/html/rfc6762 section 10:
    /// All records NOT containing Host in the record OR Rdata should have a default TTL of 75 mins
    /// </summary>
    public static readonly TimeSpan NonHostTTL = TimeSpan.FromMinutes(75);

    /// <summary>
    ///   Get the network interfaces that are useable.
    /// </summary>
    /// <returns>
    ///   A sequence of <see cref="NetworkInterface"/>.
    /// </returns>
    /// <remarks>
    ///   The following filters are applied
    ///   <list type="bullet">
    ///   <item><description>interface is enabled</description></item>
    ///   <item><description>interface is not a loopback</description></item>
    ///   </list>
    ///   <para>
    ///   If no network interface is operational, then the loopback interface(s)
    ///   are included (127.0.0.1 and/or ::1).
    ///   </para>
    /// </remarks>
    public static IEnumerable<NetworkInterface> GetNetworkInterfaces()
    {
        var nics = NetworkInterface.GetAllNetworkInterfaces()
            .Where(static nic => nic is { OperationalStatus: OperationalStatus.Up, IsReceiveOnly: false, SupportsMulticast: true }
                                 && (IncludeLoopbackInterfaces || (nic.NetworkInterfaceType != NetworkInterfaceType.Loopback))).ToArray();
        if (nics.Length > 0)
            return nics;

        // Special case: no operational NIC, then use loopbacks.
        return NetworkInterface.GetAllNetworkInterfaces()
            .Where(static nic => nic is { OperationalStatus: OperationalStatus.Up, IsReceiveOnly: false, SupportsMulticast: true });
    }

    /// <summary>
    ///   Get the IP addresses of the local machine.
    /// </summary>
    /// <returns>
    ///   A sequence of IP addresses of the local machine.
    /// </returns>
    /// <remarks>
    ///   The loopback addresses (127.0.0.1 and ::1) are NOT included in the
    ///   returned sequences.
    /// </remarks>
    public static IEnumerable<IPAddress> GetIPAddresses()
    {
        return GetNetworkInterfaces()
            .SelectMany(static nic => nic.GetIPProperties().UnicastAddresses)
            .Select(static u => u.Address);
    }

    /// <summary>
    ///   Get the link local IP addresses of the local machine.
    /// </summary>
    /// <returns>
    ///   A sequence of IP addresses.
    /// </returns>
    /// <remarks>
    ///   All IPv4 addresses are considered link local.
    /// </remarks>
    /// <seealso href="https://en.wikipedia.org/wiki/Link-local_address"/>
    public static IEnumerable<IPAddress> GetLinkLocalAddresses()
    {
        return GetIPAddresses()
            .Where(static a => a.AddressFamily == AddressFamily.InterNetwork ||
                               a is { AddressFamily: AddressFamily.InterNetworkV6, IsIPv6LinkLocal: true });
    }

    /// <summary>
    ///   Start the service.
    /// </summary>
    /// <remarks>
    ///   Watches for network changes until <see cref="Stop"/> or <see cref="Dispose()"/> is called.
    ///   Until then, the service is not freed by the garbage collector.
    ///   <see cref="Stop"/> clears some event handlers, so set them again before the next Start.
    ///   <para>
    ///   When <paramref name="cancellationToken"/> is cancelled, the service stops listening
    ///   and ignores network changes. Call <see cref="Stop"/> or <see cref="Dispose()"/> to free the service.
    ///   </para>
    /// </remarks>
    /// <exception cref="ObjectDisposedException">
    ///   When the service is disposed.
    /// </exception>
    public async Task Start(CancellationToken cancellationToken)
    {
#if NETSTANDARD2_0
        if (_disposed)
            throw new ObjectDisposedException(nameof(MulticastService));
#else
        ObjectDisposedException.ThrowIf(_disposed, this);
#endif
        _maxPacketSize = MaxDatagramSize - PacketOverhead;

        var session = new Session(cancellationToken);
        List<NetworkInterface> added;
        lock (_lock)
        {
            // Dispose can run between the first check and this lock.
#if NETSTANDARD2_0
            if (_disposed)
                throw new ObjectDisposedException(nameof(MulticastService));
#else
            ObjectDisposedException.ThrowIf(_disposed, this);
#endif

            EndSession();
            _session = session;

            // Subscribe before the first scan, so that no change is lost.
            // The handlers do not take _lock on the calling thread, so this cannot deadlock.
            try
            {
                NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;
                NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityChanged;
            }
            catch (Exception e) when (e is PlatformNotSupportedException or NetworkInformationException)
            {
                // Some platforms or sandboxes do not allow this. Work with the interfaces found at start.
                _logger?.NetworkChangeUnavailable(e);
            }

            added = FindNetworkInterfaces(session);
        }

        await RaiseNetworkInterfaceDiscovered(session, added);
    }

    /// <summary>
    ///   Stop the service.
    /// </summary>
    /// <remarks>
    ///   Clears <see cref="QueryReceived"/>, <see cref="AnswerReceived"/> and <see cref="NetworkInterfaceDiscovered"/>,
    ///   and stops watching network changes.
    /// </remarks>
    public void Stop()
    {
        // Clear the event handlers that Stop documents.
        QueryReceived = null;
        AnswerReceived = null;
        NetworkInterfaceDiscovered = null;
        lock (_lock)
        {
            EndSession();
        }
    }

    /// <summary>
    ///   Ends the current session, removes the network change handlers and stops the current UDP listener.
    ///   Must be called while holding <see cref="_lock"/>.
    /// </summary>
    private void EndSession()
    {
        _session = null;
        _client?.Dispose();
        _client = null;
        try
        {
            NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged;
            NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityChanged;
        }
        catch (Exception e) when (e is PlatformNotSupportedException or NetworkInformationException)
        {
            // Start could not subscribe either.
        }
    }

    private void OnNetworkAddressChanged(object? sender, EventArgs e) => QueueNetworkChange();

    private void OnNetworkAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e) => QueueNetworkChange();

    /// <summary>
    ///   Handles a network change on the thread pool.
    ///   NetworkChange can hold its own lock while it calls the handlers, so taking <see cref="_lock"/> here could deadlock with <see cref="Start"/>.
    ///   Only one scan is queued at a time. Changes that come before it starts are handled by the same scan.
    /// </summary>
    private void QueueNetworkChange()
    {
        if (Interlocked.Exchange(ref _scanQueued, 1) == 0)
            ThreadPool.QueueUserWorkItem(static state => ((MulticastService)state!).OnNetworkChange(), this);
    }

    private void OnNetworkChange()
    {
        // Reset before the scan, so that a change during the scan queues a new scan.
        Interlocked.Exchange(ref _scanQueued, 0);

        try
        {
            Session? session;
            List<NetworkInterface> added;
            lock (_lock)
            {
                session = _session;
                if (session is null || session.CancellationToken.IsCancellationRequested)
                    return;

                added = FindNetworkInterfaces(session);
            }

            _ = RaiseNetworkInterfaceDiscovered(session, added);
        }
        catch
        {
            // This runs on the thread pool. An exception here, for example from a failing logger,
            // must not end the process.
        }
    }

    /// <summary>
    ///   Finds new and lost network interfaces and creates a new client when the interfaces or their addresses changed.
    ///   Must be called while holding <see cref="_lock"/>.
    /// </summary>
    /// <returns>The new network interfaces. Empty if the scan fails or the session ended.</returns>
    private List<NetworkInterface> FindNetworkInterfaces(Session session)
    {
        List<NetworkInterface> added = [];
        try
        {
            _logger?.FindingNetworkInterfaces();

            List<NetworkInterfaceState> current = [];
            foreach (var nic in GetNetworkInterfaces())
            {
                // The interface can go away between the two calls. Then it is not used now.
                if (TryGetLocalAddresses(nic, out var addresses))
                    current.Add(new NetworkInterfaceState(nic, addresses));
            }

            List<NetworkInterface> removed = [];
            var changed = CompareNetworkInterfaces(session.KnownNics, current, added, removed);

            foreach (var nic in removed)
                _logger?.RemovedNic(nic.Name);

            foreach (var nic in added)
                _logger?.FoundNic(nic.Name);

            // Only create client if something has changed.
            if (changed)
            {
                var nics = current.ConvertAll(static state => state.Nic);
                var client = new MulticastClient(UseIpv4, UseIpv6, _networkInterfacesFilter?.Invoke(nics) ?? nics, session.CancellationToken, _loggerFactory?.CreateLogger<MulticastClient>());
                client.MessageReceived += OnDnsMessage;

                // The filter and the logger are user code and can call Stop or Start.
                if (session != _session)
                {
                    client.Dispose();
                    return [];
                }

                _client?.Dispose();
                _client = client;
            }

            // Set after the client is created. If that fails, the next network change tries again.
            session.KnownNics = current;

            // Magic from @eshvatskyi
            //
            // I've seen situation when NetworkAddressChanged is not triggered
            // (wifi off, but NIC is not disabled, wifi - on, NIC was not changed
            // so no event). Rebinding fixes this.
            //
            // Do magic only on Windows.
            // Both events use the same listener, so both handlers are removed and added again.
            // Skip it if user code (filter or logger) ended the session.
            if (OperatingSystem.IsWindows() && session == _session)
            {
                try
                {
                    NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged;
                    NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityChanged;
                    NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;
                    NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityChanged;
                }
                catch (Exception e) when (e is PlatformNotSupportedException or NetworkInformationException)
                {
                    // The scan result is still valid, so the new interfaces are still reported.
                    _logger?.NetworkChangeUnavailable(e);
                }
            }
        }
        catch (Exception e)
        {
            _logger?.FindNicsFailed(e);
            return [];
        }

        return added;
    }

    /// <summary>
    ///   Raises <see cref="NetworkInterfaceDiscovered"/> if <paramref name="session"/> is still the current session.
    ///   Must be called without holding <see cref="_lock"/>, so that the handler can call <see cref="Start"/> or <see cref="Stop"/>.
    /// </summary>
    private async Task RaiseNetworkInterfaceDiscovered(Session session, List<NetworkInterface> added)
    {
        if (added.Count == 0 || session != _session || NetworkInterfaceDiscovered is not { } handler)
            return;

        try
        {
            await handler(new NetworkInterfaceEventArgs
            {
                NetworkInterfaces = added
            });
        }
        catch (Exception e)
        {
            _logger?.NetworkInterfaceDiscoveredFailed(e);
        }
    }

    private static bool TryGetLocalAddresses(NetworkInterface nic, out IPAddress[] addresses)
    {
        try
        {
            addresses = MulticastClient.GetNetworkInterfaceLocalAddresses(nic).ToArray();
            return true;
        }
        catch (NetworkInformationException)
        {
            addresses = [];
            return false;
        }
    }

    /// <summary>
    ///   The state of one <see cref="Start"/> call. It ends when <see cref="Stop"/>, <see cref="Start"/> or <see cref="Dispose()"/> is called.
    /// </summary>
    private sealed class Session(CancellationToken cancellationToken)
    {
        public CancellationToken CancellationToken { get; } = cancellationToken;

        /// <summary>
        ///   The network interfaces from the last scan. Only used while holding <see cref="_lock"/>.
        /// </summary>
        public List<NetworkInterfaceState> KnownNics { get; set; } = [];
    }

    /// <summary>
    ///   A network interface and the local addresses that the client uses for it.
    /// </summary>
    internal readonly struct NetworkInterfaceState(NetworkInterface nic, IPAddress[] addresses)
    {
        public NetworkInterface Nic { get; } = nic;

        public IPAddress[] Addresses { get; } = addresses;
    }

    /// <summary>
    ///   Compares two lists of network interfaces by <see cref="NetworkInterface.Id"/> and by their addresses.
    /// </summary>
    /// <param name="known">The interfaces from the last scan.</param>
    /// <param name="current">The interfaces from this scan.</param>
    /// <param name="added">Receives the interfaces in <paramref name="current"/> that are not in <paramref name="known"/>. The list is not cleared.</param>
    /// <param name="removed">Receives the interfaces in <paramref name="known"/> that are not in <paramref name="current"/>. The list is not cleared.</param>
    /// <returns>
    ///   <b>true</b> if an interface was added or removed, or if an interface with the same Id has other addresses.
    /// </returns>
    internal static bool CompareNetworkInterfaces(List<NetworkInterfaceState> known, List<NetworkInterfaceState> current,
        List<NetworkInterface> added, List<NetworkInterface> removed)
    {
        var changed = false;

        foreach (var k in known)
        {
            if (IndexOfId(current, k.Nic.Id) < 0)
            {
                removed.Add(k.Nic);
                changed = true;
            }
        }

        foreach (var n in current)
        {
            var index = IndexOfId(known, n.Nic.Id);
            if (index < 0)
            {
                added.Add(n.Nic);
                changed = true;
            }
            else if (!SameAddresses(known[index].Addresses, n.Addresses))
            {
                changed = true;
            }
        }

        return changed;

        static int IndexOfId(List<NetworkInterfaceState> nics, string id)
        {
            for (var i = 0; i < nics.Count; i++)
            {
                if (string.Equals(nics[i].Nic.Id, id, StringComparison.Ordinal))
                    return i;
            }

            return -1;
        }

        // Order does not matter. The lists are short, so a loop is fast enough.
        static bool SameAddresses(IPAddress[] a, IPAddress[] b)
        {
            if (a.Length != b.Length)
                return false;

            foreach (var address in a)
            {
                if (Array.IndexOf(b, address) < 0)
                    return false;
            }

            foreach (var address in b)
            {
                if (Array.IndexOf(a, address) < 0)
                    return false;
            }

            return true;
        }
    }

    /// <inheritdoc />
    public async Task<Message> ResolveAsync(Message request, CancellationToken cancel = default)
    {
        var tsc = new TaskCompletionSource<Message>();

        cancel.Register(() =>
        {
            AnswerReceived -= CheckResponse;
            tsc.TrySetCanceled(cancel);
        });

        AnswerReceived += CheckResponse;
        await SendQuery(request);

        return await tsc.Task;

        Task CheckResponse(MessageEventArgs e)
        {
            var response = e.Message;
            if (request.Questions.TrueForAll(q => response.Answers.Any(a => a.Name == q.Name)))
            {
                AnswerReceived -= CheckResponse;
                tsc.SetResult(response);
            }

            return Task.CompletedTask;
        }
    }

    /// <summary>
    ///   Ask for answers about a name.
    /// </summary>
    /// <param name="name">
    ///   A domain name that should end with ".local", e.g. "myservice.local".
    /// </param>
    /// <param name="class">
    ///   The class, defaults to <see cref="DnsClass.IN"/>.
    /// </param>
    /// <param name="type">
    ///   The question type, defaults to <see cref="DnsType.ANY"/>.
    /// </param>
    /// <remarks>
    ///   Answers to any query are obtained on the <see cref="AnswerReceived"/>
    ///   event.
    /// </remarks>
    /// <exception cref="InvalidOperationException">
    ///   When the service has not started.
    /// </exception>
    public async Task SendQuery(DomainName name, DnsClass @class = DnsClass.IN, DnsType type = DnsType.ANY)
    {
        var msg = new Message
        {
            Opcode = MessageOperation.Query,
            QR = false
        };
        msg.Questions.Add(new Question
        {
            Name = name,
            Class = @class,
            Type = type
        });

        await SendQuery(msg);
    }

    /// <summary>
    ///   Ask for answers about a name and accept unicast and/or broadcast response.
    /// </summary>
    /// <param name="name">
    ///   A domain name that should end with ".local", e.g. "myservice.local".
    /// </param>
    /// <param name="class">
    ///   The class, defaults to <see cref="DnsClass.IN"/>.
    /// </param>
    /// <param name="type">
    ///   The question type, defaults to <see cref="DnsType.ANY"/>.
    /// </param>
    /// <remarks>
    ///   Send a "QU" question (unicast). The most significant bit of the Class is set.
    ///   Answers to any query are obtained on the <see cref="AnswerReceived"/>
    ///   event.
    /// </remarks>
    /// <exception cref="InvalidOperationException">
    ///   When the service has not started.
    /// </exception>
    public async Task SendUnicastQuery(DomainName name, DnsClass @class = DnsClass.IN, DnsType type = DnsType.ANY)
    {
        var msg = new Message
        {
            Opcode = MessageOperation.Query,
            QR = false
        };
        msg.Questions.Add(new Question
        {
            Name = name,
            Class = (DnsClass)((ushort)@class | UnicastResponseBit),
            Type = type
        });

        await SendQuery(msg);
    }

    /// <summary>
    ///   Ask for answers.
    /// </summary>
    /// <param name="msg">
    ///   A query message.
    /// </param>
    /// <remarks>
    ///   Answers to any query are obtained on the <see cref="AnswerReceived"/>
    ///   event.
    /// </remarks>
    /// <exception cref="InvalidOperationException">
    ///   When the service has not started.
    /// </exception>
    /// <exception cref="ArgumentOutOfRangeException">
    ///   When the serialized <paramref name="msg"/> is too large.
    /// </exception>
    public async Task SendQuery(Message msg)
    {
        UpdateTTL(msg, false);
        await SendAsync(msg, false);
    }

    /// <summary>
    ///   Send an answer to a query.
    /// </summary>
    /// <param name="answer">
    ///   The answer message.
    /// </param>
    /// <param name="checkDuplicate">
    ///   If <b>true</b>, then if the same <paramref name="answer"/> was
    ///   recently sent it will not be sent again.
    /// </param>
    /// <param name="unicastEndpoint">
    ///     If defined, will generate a unicast response to the provided endpoint
    /// </param>
    /// <exception cref="InvalidOperationException">
    ///   When the service has not started.
    /// </exception>
    /// <exception cref="ArgumentOutOfRangeException">
    ///   When the serialized <paramref name="answer"/> is too large.
    /// </exception>
    /// <remarks>
    ///   <para>
    ///   The <see cref="Message.AA"/> flag is set to true,
    ///   the <see cref="Message.Id"/> set to zero and any questions are removed.
    ///   </para>
    ///   <para>
    ///   The <paramref name="answer"/> is <see cref="Message.Truncate">truncated</see>
    ///   if exceeds the maximum packet length.
    ///   </para>
    ///   <para>
    ///   <paramref name="checkDuplicate"/> should always be <b>true</b> except
    ///   when <see href="https://tools.ietf.org/html/rfc6762#section-8.1">answering a probe</see>.
    ///   </para>
    ///   <note type="caution">
    ///   If possible the <see cref="SendAnswer(Message, MessageEventArgs, bool, IPEndPoint)"/>
    ///   method should be used, so that legacy unicast queries are supported.
    ///   </note>
    /// </remarks>
    /// <see cref="QueryReceived"/>
    /// <seealso cref="Message.CreateResponse"/>
    public async Task SendAnswer(Message answer, bool checkDuplicate = true, IPEndPoint? unicastEndpoint = null)
    {
        // All MDNS answers are authoritative and have a transaction
        // ID of zero.
        answer.AA = true;
        answer.Id = 0;
        answer.Opcode = MessageOperation.Query;
        answer.RA = false;
        answer.AD = false;
        answer.CD = false;

        // All MDNS answers must not contain any questions.
        answer.Questions.Clear();

        answer.Truncate(_maxPacketSize);

        UpdateTTL(answer, false);
        await SendAsync(answer, checkDuplicate, unicastEndpoint);
    }

    /// <summary>
    ///   Send an answer to a query.
    /// </summary>
    /// <param name="answer">
    ///   The answer message.
    /// </param>
    /// <param name="query">
    ///   The query that is being answered.
    /// </param>
    /// <param name="checkDuplicate">
    ///   If <b>true</b>, then if the same <paramref name="answer"/> was
    ///   recently sent it will not be sent again.
    /// </param>
    /// <param name="endPoint">
    ///     The endpoint to send data (unicast) or null (multicast)
    /// </param>
    /// <exception cref="InvalidOperationException">
    ///   When the service has not started.
    /// </exception>
    /// <exception cref="ArgumentOutOfRangeException">
    ///   When the serialized <paramref name="answer"/> is too large.
    /// </exception>
    /// <remarks>
    ///   <para>
    ///   If the <paramref name="query"/> is a standard multicast query (sent to port 5353), then
    ///   <see cref="SendAnswer(Message, bool, IPEndPoint)"/> is called.
    ///   </para>
    ///   <para>
    ///   Otherwise a legacy unicast response is sent to sender's end point.
    ///   The <see cref="Message.AA"/> flag is set to true,
    ///   the <see cref="Message.Id"/> is set to query's ID,
    ///   the <see cref="Message.Questions"/> is set to the query's questions,
    ///   and all resource record TTLs have a max value of 10 seconds.
    ///   </para>
    ///   <para>
    ///   The <paramref name="answer"/> is <see cref="Message.Truncate">truncated</see>
    ///   if exceeds the maximum packet length.
    ///   </para>
    ///   <para>
    ///   <paramref name="checkDuplicate"/> should always be <b>true</b> except
    ///   when <see href="https://tools.ietf.org/html/rfc6762#section-8.1">answering a probe</see>.
    ///   </para>
    /// </remarks>
    public async Task SendAnswer(Message answer, MessageEventArgs query, bool checkDuplicate = true, IPEndPoint? endPoint = null)
    {
        if (!query.IsLegacyUnicast)
        {
            await SendAnswer(answer, checkDuplicate, endPoint);
            return;
        }

        answer.AA = true;
        answer.Id = query.Message.Id;
        answer.Questions.Clear();
        answer.Questions.AddRange(query.Message.Questions);
        answer.Truncate(_maxPacketSize);

        UpdateTTL(answer, true);

        await SendAsync(answer, checkDuplicate, query.RemoteEndPoint);
    }

    private async Task SendAsync(Message msg, bool checkDuplicate, IPEndPoint? remoteEndPoint = null)
    {
        var packet = msg.ToByteArray();
        if (packet.Length > _maxPacketSize)
        {
            throw new ArgumentOutOfRangeException($"Exceeds max packet size of {_maxPacketSize.ToString(NumberFormatInfo.InvariantInfo)}.");
        }

        if (checkDuplicate && !_sentMessages.TryAdd(packet))
        {
            return;
        }

        if (remoteEndPoint == null)
        {
            // Standard multicast response
            // ReSharper disable once InconsistentlySynchronizedField
            var client = _client;
            if (client != null)
            {
                await client.SendAsync(packet);
            }
        }
        // Unicast response
        else
        {
            var unicastClient = (remoteEndPoint.Address.AddressFamily == AddressFamily.InterNetwork)
                ? _unicastClientIp4 : _unicastClientIp6;

            if (unicastClient != null)
                await unicastClient.SendAsync(packet, packet.Length, remoteEndPoint);
        }
    }

    private static void UpdateTTL(Message msg, bool legacy)
    {
        foreach (var r in msg.Answers)
            UpdateRecord(r, legacy);

        foreach (var r in msg.AdditionalRecords)
            UpdateRecord(r, legacy);

        foreach (var r in msg.AuthorityRecords)
            UpdateRecord(r, legacy);
    }

    private static void UpdateRecord(ResourceRecord record, bool legacy)
    {
        switch (record.Type)
        {
            case DnsType.A:
            case DnsType.AAAA:
            case DnsType.SRV:
            case DnsType.HINFO:
            case DnsType.PTR:
                if (record.TTL != TimeSpan.Zero)
                    record.TTL = HostRecordTTL;
                break;
            default:
                if (record.TTL != TimeSpan.Zero)
                    record.TTL = NonHostTTL;
                break;
        }

        if (legacy && record.TTL > MaxLegacyUnicastTtl)
            record.TTL = MaxLegacyUnicastTtl;
    }

    /// <summary>
    ///   Called by the MulticastClient when a DNS message is received.
    /// </summary>
    /// <param name="result">
    ///   The received message <see cref="UdpReceiveResult"/>.
    /// </param>
    /// <remarks>
    ///   Decodes the <paramref name="result"/> and then raises
    ///   either the <see cref="QueryReceived"/> or <see cref="AnswerReceived"/> event.
    ///   <para>
    ///   Multicast DNS messages received with an OPCODE or RCODE other than zero
    ///   are silently ignored.
    ///   </para>
    ///   <para>
    ///   If the message cannot be decoded, then the <see cref="MalformedMessage"/>
    ///   event is raised.
    ///   </para>
    /// </remarks>
    public async Task OnDnsMessage(UdpReceiveResult result)
    {
        // If recently received, then ignore.
        if (IgnoreDuplicateMessages && !_receivedMessages.TryAdd(result.Buffer))
        {
            return;
        }

        var msg = new Message();
        try
        {
            msg.Read(result.Buffer, 0, result.Buffer.Length);
        }
        catch (Exception e)
        {
            _logger?.ReceivedMalformedMessage(e);
            if (MalformedMessage is not null)
                await MalformedMessage(result.Buffer);

            return; // eat the exception
        }

        //Section 18.3 An opcode other than 0 must be silently ignored
        if (msg.Opcode != MessageOperation.Query || msg.Status != MessageStatus.NoError)
        {
            return;
        }

        // Dispatch the message.
        try
        {
            if (msg is { IsQuery: true, Questions.Count: > 0 })
            {
                if (QueryReceived is not null)
                    await QueryReceived(new MessageEventArgs { Message = msg, RemoteEndPoint = result.RemoteEndPoint });
            }
            else if (msg is { IsResponse: true, Answers.Count: > 0 } && AnswerReceived is not null)
            {
                await AnswerReceived(new MessageEventArgs { Message = msg, RemoteEndPoint = result.RemoteEndPoint });
            }
        }
        catch (Exception e)
        {
            _logger?.ReceiveHandlerFailed(e);
            // eat the exception
        }
    }

    #region IDisposable Support

    /// <summary>
    ///  Dispose of the resources.
    /// </summary>
    /// <param name="disposing"></param>
    protected virtual void Dispose(bool disposing)
    {
        if (!disposing)
            return;

        _disposed = true;

        //Dispose of the clients
        _unicastClientIp4?.Dispose();
        _unicastClientIp6?.Dispose();
        Stop();
    }

    /// <inheritdoc />
    public void Dispose()
    {
        Dispose(true);
        GC.SuppressFinalize(this);
    }

    #endregion IDisposable Support
}
