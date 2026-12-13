# ureq-winunsafe

This crate isolates Windows-specific `unsafe` code for [ureq]. Safe Rust
wrappers for Windows calls and their safety documentation live here so
the main ureq crate can keep `#![forbid(unsafe_code)]`.

For example, `cancel_io_ex` can help wake a blocked reader during TCP
shutdown. It borrows the socket and asks Windows to cancel pending I/O
on that handle, including writes and requests from other threads in the
same process.

```no_run
use std::io;
use std::net::{Shutdown, TcpStream};

fn stop_connection(socket: &TcpStream) -> io::Result<()> {
    socket.shutdown(Shutdown::Both)?;
    ureq_winunsafe::cancel_io_ex(socket)
}
```

`cancel_io_ex` leaves the socket open. A successful return means Windows
accepted the request or found no pending I/O. Each operation reports its
own completion.

The [audited `TcpStream` reads and writes](SAFETY.md) are synchronous
even across threads. If another library submits a Windows overlapped
request on the same handle, `cancel_io_ex` can cancel it too. After
Windows cancels such a request, [Winsock] recommends closing the socket
and describes further use as undefined.

[ureq]: https://github.com/algesten/ureq
[Winsock]: https://learn.microsoft.com/en-us/windows/win32/winsock/overlapped-i-o-and-event-objects-2
