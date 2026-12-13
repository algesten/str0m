# ureq-winunsafe

A Windows-only wrapper for requesting cancellation of outstanding I/O on a TCP
socket. Its only function is `cancel_io_ex(&TcpStream) -> std::io::Result<()>`.
It borrows the socket for the call. Other references may exist and may issue I/O
concurrently.

One use is to wake a blocked reader when shutting down a connection:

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

The [safety audit](SAFETY.md) considers every caller allowed by the safe
signature. Soundness remains unresolved for socket reuse after cancelling
overlapped I/O.
