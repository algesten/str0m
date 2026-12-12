# ureq-winunsafe

A Windows-only Rust library exposing one function,
`cancel_io_ex(&TcpStream) -> std::io::Result<()>`,
for interrupting pending socket I/O during terminal connection shutdown.

Call it from the thread initiating shutdown, using the same socket the reader
holds. A shared `Arc<TcpStream>` can supply the borrow.

```no_run
use std::io;
use std::net::{Shutdown, TcpStream};

fn stop_connection(socket: &TcpStream) -> io::Result<()> {
    socket.shutdown(Shutdown::Both)?;
    ureq_winunsafe::cancel_io_ex(socket)
}
```

A successful return means Windows accepted the cancellation request or found
no pending I/O. The reader observes completion through its own read result.

The safety audit covers terminal shutdown of a synchronous TCP connection.
It records an open question about subsequent use through aliases after
cancelling overlapped I/O. [Safety audit](SAFETY.md).
