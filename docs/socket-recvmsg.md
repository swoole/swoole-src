# Receiving UDP control messages in a coroutine

`Swoole\Coroutine\Socket::recvmsg(array &$message, int $flags = 0, float $timeout = 0): int|false`
receives one IPv4 or IPv6 UDP datagram. Use it when the application needs the destination
address, receiving interface or truncation flags. For the payload and sender alone,
`recvfrom()` is simpler.

```php
use Swoole\Coroutine\Socket;
use function Swoole\Coroutine\run;

run(function () {
    $socket = new Socket(AF_INET, SOCK_DGRAM);
    if (defined('IP_PKTINFO')) {
        $socket->setOption(IPPROTO_IP, IP_PKTINFO, 1);
    }
    $socket->bind('0.0.0.0', 9501);

    $message = ['buffer_size' => 65536, 'controllen' => 512];
    $n = $socket->recvmsg($message, 0, 3.0);
    if ($n === false) {
        throw new RuntimeException($socket->errMsg, $socket->errCode);
    }
    if ($message['flags'] & (MSG_TRUNC | MSG_CTRUNC)) {
        throw new RuntimeException('Incomplete datagram or control data');
    }
    var_dump($message['name'], $message['iov'][0], $message['control']);
});
```

Set socket options before packets arrive. A successful call replaces the input array,
so supply fresh buffer sizes for each receive. A failure leaves the input unchanged.
Zero is a successful receive of an empty datagram.

| Field | Meaning |
| --- | --- |
| `buffer_size` | Input payload capacity in bytes, 1 to 100 MiB. The method defaults to 65536. |
| `controllen` | Input control buffer size in bytes, 0 to 65536. The method defaults to 0. |
| `name` | Sender's `address` and `port`. |
| `iov` | A single payload string in an array. With Linux input flag `MSG_TRUNC`, the return value can exceed the length of this string. |
| `control` | Entries with native `level`, `type` and decoded `data`. Other control types retain their binary data. |
| `flags` | Output flags including `MSG_TRUNC` for the payload and `MSG_CTRUNC` for control data. |

## Platform differences

- Use `defined()` to check option availability and check the return value of `setOption()`.
  The same integer can identify different options on different systems.
- `IP_PKTINFO` and `IPV6_PKTINFO` report `addr` and `ifindex`. Enable IPv6 reception with
  `IPV6_RECVPKTINFO` where available, or `IPV6_PKTINFO` on Windows.
- On systems providing `IP_RECVDSTADDR`, the decoded value is the destination IPv4 string.
  When supported, `IP_RECVORIGDSTADDR` and `IPV6_RECVORIGDSTADDR` request the original
  destination address and port. Packet information alone cannot recover an original port.
- Windows uses overlapped `WSARecvMsg` with IOCP. Only `MSG_PEEK` is supported as an input
  flag. On Unix, `MSG_DONTWAIT` requests an immediate receive where supported.
- The coroutine implementation excludes stream sockets, TLS and Unix-domain sockets,
  including descriptor passing via `SCM_RIGHTS`.

## PHP sockets hook

With `SWOOLE_HOOK_SOCKETS` enabled, `socket_recvmsg()` uses the same UDP implementation
inside a coroutine. As in ext-sockets, provide a positive `controllen` and include
`'name' => []` to request the peer's `family`, `addr` and `port`. Otherwise `name` is
`null`. The hook defaults to 8192 payload bytes and returns an empty `iov` for an empty
datagram. Use `SO_RCVTIMEO` to set a timeout. Outside a coroutine the original PHP
handler remains in use.
