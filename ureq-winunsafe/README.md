# ureq-winunsafe

A Windows-only wrapper for requesting cancellation of outstanding I/O on a TCP
socket. Its only function is `cancel_io_ex(&TcpStream) -> std::io::Result<()>`.
It borrows the socket for the call. Other references may exist and may issue I/O
concurrently.

For example, a caller shutting down a connection can ask Windows to wake a
blocked reader.

```no_run
use std::io;
use std::net::{Shutdown, TcpStream};

fn stop_connection(socket: &TcpStream) -> io::Result<()> {
    socket.shutdown(Shutdown::Both)?;
    ureq_winunsafe::cancel_io_ex(socket)
}
```

A successful return means Windows accepted the cancellation request or found
no pending I/O. Each operation reports its own completion.

## Windows overlapped I/O

Concurrent `TcpStream` reads and writes use synchronous Winsock calls in
the Rust versions examined in the [safety audit](SAFETY.md). Another
library could submit Windows overlapped I/O on the same socket. The
wrapper cannot reliably detect or exclude those requests.

If Windows cancels an overlapped operation, [Winsock] recommends closing
the socket and describes continued use as undefined. Whether reuse in
that case can affect Rust memory safety remains unresolved.

[Winsock]: https://learn.microsoft.com/en-us/windows/win32/winsock/overlapped-i-o-and-event-objects-2
