//! Windows-only experiment for interrupting a blocking std TCP read at shutdown.
#![cfg(windows)]

use std::io;
use std::net::{Shutdown, TcpStream};
use std::os::windows::io::{AsRawSocket, AsSocket};
use std::ptr;

use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
use windows_sys::Win32::System::IO::CancelIoEx;

/// Shut down both directions and request cancellation of any outstanding I/O.
/// Call only for terminal shutdown. The reader still owns its buffer and must
/// return from read before the caller can consider the operation complete.
pub fn shutdown(stream: &TcpStream) -> io::Result<()> {
    stream.shutdown(Shutdown::Both)?;
    let socket = stream.as_socket();
    // SAFETY: stream keeps this socket alive for the call. A null OVERLAPPED
    // selects all pending I/O on this handle; no operation storage is passed.
    let requested = unsafe { CancelIoEx(socket.as_raw_socket() as _, ptr::null()) };
    if requested != 0 {
        return Ok(());
    }

    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_NOT_FOUND as i32) {
        return Ok(());
    }
    Err(error)
}
