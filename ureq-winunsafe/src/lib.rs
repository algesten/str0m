//! Windows socket I/O cancellation for terminal connection shutdown.
#![cfg(windows)]

use std::io;
use std::net::TcpStream;
use std::os::windows::io::{AsRawSocket, AsSocket};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, HANDLE};
use windows_sys::Win32::System::IO::CancelIoEx;

/// Ask Windows to cancel pending I/O on this handle, including writes and
/// operations issued by other threads in this process.
///
/// This experiment targets terminal shutdown of a synchronous TCP stream.
/// The caller uses [`TcpStream::shutdown`] first to disable further I/O.
/// This function neither shuts down nor closes the socket.
///
/// Returns `Ok(())` if Windows accepted the request or found no matching I/O.
/// Operations can complete normally, be canceled or fail for another reason.
/// Observe each operation's result. The request neither waits for completion
/// nor protects against new I/O racing it.
///
/// # Limitations
///
/// [Winsock] calls continued use after canceling overlapped operations
/// undefined and recommends closing the socket. A shared `&TcpStream`
/// cannot rule out such operations or later use through an alias. The
/// safety of this API for that combination remains unresolved. See
/// `SAFETY.md` before considering it for general use.
///
/// # Errors
///
/// Returns the OS error if [CancelIoEx] fails for any other reason.
///
/// [CancelIoEx]: https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex
/// [Winsock]: https://learn.microsoft.com/en-us/windows/win32/winsock/overlapped-i-o-and-event-objects-2
pub fn cancel_io_ex(s: &TcpStream) -> io::Result<()> {
    let socket = s.as_socket();
    let handle: HANDLE = ptr::without_provenance_mut(socket.as_raw_socket() as usize);

    // UNSAFE: The local FFI obligations and the limit of the argument are
    // detailed in SAFETY.md, with sources for each step.
    //
    // 1. Lifetime. TcpStream's AsSocket gives us a live, borrowed SOCKET
    //    [1]. The reference keeps its owner alive through this call even
    //    when other Arc owners drop. We neither cache nor close the handle.
    //    Shutdown disables I/O without ending the socket's lifetime [2].
    //
    // 2. Representation. RawSocket and UINT_PTR have pointer width on
    //    Windows. The system ABI takes a HANDLE [3], an opaque identifier
    //    here [4]. The conversion preserves its bits without granting any
    //    access to Rust memory. Neither side dereferences it as an address.
    //    This relies on a conforming OS and Winsock provider.
    //
    // 3. Selection. NULL is explicitly allowed [5]. We pass no buffer,
    //    callback, or OVERLAPPED storage. Cancellation can affect any
    //    outstanding operation on this handle in the process. It leaves
    //    ownership intact and does not synchronize with completion [5].
    //
    // 4. Storage. The synchronous reader keeps its buffer until recv
    //    returns [6]. Cancellation grants no permission to reuse it.
    //    Issuers of overlapped I/O must likewise keep their storage alive
    //    until actual completion, even if cancellation succeeds [5, 7].
    //
    // 5. Open issue. The borrow proves neither exclusive access nor
    //    terminal use. The synchronous experiment does not establish that
    //    arbitrary safe callers avoid Winsock's continued-use warning [7].
    //    Neither wakeup timing nor a particular read result proves safety.
    //
    // [1] https://doc.rust-lang.org/std/os/windows/io/struct.BorrowedSocket.html
    // [2] https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-shutdown
    // [3] https://github.com/microsoft/windows-rs/blob/32c3144490c016fe496a0aed769bce60987a2e9d/crates/libs/sys/src/Windows/Win32/System/IO/mod.rs#L3
    // [4] https://learn.microsoft.com/en-us/windows/win32/winsock/descriptor-allocation-2
    // [5] https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex
    // [6] https://github.com/rust-lang/rust/blob/1.100.0/library/std/src/sys/net/connection/socket/windows.rs#L228-L256
    // [7] https://learn.microsoft.com/en-us/windows/win32/winsock/overlapped-i-o-and-event-objects-2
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
