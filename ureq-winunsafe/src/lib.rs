//! Windows socket I/O cancellation for terminal connection shutdown.
#![cfg(windows)]

use std::io;
use std::net::TcpStream;
use std::os::windows::io::{AsRawSocket, AsSocket};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, HANDLE};
use windows_sys::Win32::System::IO::CancelIoEx;

/// Request cancellation of pending reads and writes on this socket handle
/// issued by any thread in this process. Intended for terminal shutdown:
/// the caller shuts down the socket first, then calls this function to wake
/// I/O already in flight. This function performs only the cancellation step.
///
/// Returns `Ok(())` if Windows accepted the request or found no pending I/O.
/// Completion can race cancellation, and a successful request can return
/// before the reader wakes. Observe the read's own result for its outcome.
///
/// # Errors
///
/// Returns the OS error if Windows rejects the request for any other reason.
///
/// See [CancelIoEx] and Microsoft's [Winsock cancellation guidance].
///
/// [CancelIoEx]: https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex
/// [Winsock cancellation guidance]: https://learn.microsoft.com/en-us/windows/win32/winsock/overlapped-i-o-and-event-objects-2
pub fn cancel_io_ex(s: &TcpStream) -> io::Result<()> {
    let socket = s.as_socket();
    let handle = socket.as_raw_socket() as HANDLE;

    // UNSAFE: CancelIoEx takes a native handle and an optional OVERLAPPED
    // pointer. Neither argument transfers ownership. The argument for each is:
    //
    // 1. Handle identity and lifetime. AsSocket borrows the Winsock SOCKET
    //    owned by this live TcpStream [1]. Converting its raw value to HANDLE
    //    preserves the pointer-sized socket identifier used by the Win32
    //    binding [2, 3]. Windows consumes it as an opaque handle; we never
    //    dereference it as a Rust pointer or construct another owner from it.
    //    We obtain it anew inside this call. The borrow keeps the stream live
    //    through the syscall, including when another Arc owner is dropped.
    //
    // 2. Operation selection. NULL is an explicitly supported input [3].
    //    It requests cancellation of outstanding I/O on this handle across
    //    this process's threads, including writes. We provide no pointer to
    //    a Rust buffer or to another thread's OVERLAPPED. Consequently there
    //    is no such allocation for this wrapper to pin, inspect, or release.
    //
    // 3. Completion belongs to the original I/O operation. A successful
    //    return only acknowledges the request [3]. In ureq the reading
    //    thread retains its buffer until std's blocking read returns [4].
    //    This wrapper never treats the request as permission to free or
    //    reuse operation storage. Code independently issuing overlapped I/O
    //    retains its usual obligation to wait for completion.
    //
    // 4. Limits of the contract. Cancellation depends on the provider and
    //    the operation's state [5]. Winsock warns about continued use after
    //    cancelling overlapped operations [6]; ureq uses this at terminal
    //    shutdown. Neither prompt wakeup nor one specific read error is a
    //    premise of the Rust safety argument.
    //
    // [1] https://doc.rust-lang.org/std/os/windows/io/trait.AsSocket.html
    // [2] https://docs.rs/windows-sys/0.61.2/windows_sys/Win32/System/IO/fn.CancelIoEx.html
    // [3] https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex
    // [4] https://github.com/rust-lang/rust/blob/1.89.0/library/std/src/sys/net/connection/socket/windows.rs#L301-L328
    // [5] https://learn.microsoft.com/en-us/windows/win32/fileio/canceling-pending-i-o-operations
    // [6] https://learn.microsoft.com/en-us/windows/win32/winsock/overlapped-i-o-and-event-objects-2
    let requested = unsafe { CancelIoEx(handle, ptr::null()) };
    if requested != 0 {
        return Ok(());
    }

    // Capture GetLastError before another OS call can overwrite it. An empty
    // set of pending operations is an expected race with normal completion.
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_NOT_FOUND as i32) {
        return Ok(());
    }
    Err(error)
}
