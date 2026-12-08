//! Zero-dependency POSIX USB-C Serial Port driver (`termios` via `libc`) + port discovery.
//!
//! Targets `nRF52840` USB-CDC devices (Seeed Wio Tracker L1 Pro, LilyGO T-Echo)
//! natively on macOS (`/dev/cu.usbmodem*`) and Linux (`/dev/ttyACM*`, `/dev/ttyUSB*`).

use std::ffi::CString;
use std::fs;
use std::io;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Discover candidate USB-C serial radio ports on macOS and Linux.
pub fn list_serial_ports() -> Vec<PathBuf> {
    let mut ports = Vec::new();
    let Ok(entries) = fs::read_dir("/dev") else {
        return ports;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        let is_usb_serial = s.starts_with("cu.usbmodem")
            || s.starts_with("cu.usbserial")
            || s.starts_with("ttyACM")
            || s.starts_with("ttyUSB");
        if is_usb_serial {
            ports.push(entry.path());
        }
    }
    ports.sort();
    ports
}

/// Raw POSIX 115200 8N1 USB-C serial port handle (`RAII` close on drop).
pub struct SerialPort {
    fd: libc::c_int,
}

impl SerialPort {
    /// Open `path` at 115200 baud, 8N1, raw mode with `read_timeout_ds` deciseconds timeout
    /// (e.g., `5` = 500ms per `read_chunk` call).
    ///
    /// Security hardening: opens with `O_RDWR | O_NOCTTY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC`,
    /// verifies `isatty(fd) == 1` and character-device `S_IFCHR` mode, configures `CLOCAL`, and then
    /// clears `O_NONBLOCK` so `VTIME` timeouts operate cleanly without blocking on DCD during `open()`.
    pub fn open_115200(path: &Path, read_timeout_ds: u8) -> io::Result<Self> {
        let cpath = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))?;

        let fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDWR
                    | libc::O_NOCTTY
                    | libc::O_NONBLOCK
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        // Verify character device + real TTY before touching termios.
        let mut st = MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }
        let st = unsafe { st.assume_init() };
        if (st.st_mode & libc::S_IFMT) != libc::S_IFCHR || unsafe { libc::isatty(fd) } != 1 {
            unsafe { libc::close(fd) };
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "serial path is not a character TTY device",
            ));
        }

        let mut tio = MaybeUninit::<libc::termios>::uninit();
        if unsafe { libc::tcgetattr(fd, tio.as_mut_ptr()) } != 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }
        let mut tio = unsafe { tio.assume_init() };
        unsafe {
            libc::cfmakeraw(&mut tio);
            libc::cfsetispeed(&mut tio, libc::B115200);
            libc::cfsetospeed(&mut tio, libc::B115200);
        }
        tio.c_cflag |= libc::CLOCAL | libc::CREAD;
        tio.c_cc[libc::VMIN] = 0;
        tio.c_cc[libc::VTIME] = read_timeout_ds;

        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &tio) } != 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }

        // Clear `O_NONBLOCK` now that `CLOCAL` is active so `VMIN=0, VTIME=read_timeout_ds` works cleanly.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }

        // Assert DTR + RTS so nRF52840 TinyUSB CDC firmware enables host TX/RX.
        let modem_bits: libc::c_int = libc::TIOCM_DTR | libc::TIOCM_RTS;
        unsafe {
            libc::ioctl(fd, libc::TIOCMBIS, &modem_bits);
        }
        Ok(Self { fd })
    }

    /// Write all bytes to the USB-C serial radio.
    pub fn write_all(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let n = unsafe {
                libc::write(self.fd, data.as_ptr().cast::<libc::c_void>(), data.len())
            };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            data = &data[n as usize..];
        }
        Ok(())
    }

    /// Read available bytes (up to `buf.len()`) respecting the configured VTIME timeout.
    pub fn read_chunk(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = unsafe {
            libc::read(
                self.fd,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    /// Probe whether the underlying USB-CDC TTY descriptor is still attached (`tcgetattr == 0`).
    ///
    /// On both Linux (`cdc_acm` / `usbserial`) and macOS (`IOSerialBSDClient`), an idle connected
    /// radio returns `Ok(0)` on `VTIME` timeout AND passes `tcgetattr`, whereas an unplugged or
    /// powered-down USB radio immediately fails `tcgetattr` with `ENXIO`/`EIO`.
    pub fn is_healthy(&self) -> bool {
        let mut tio = MaybeUninit::<libc::termios>::uninit();
        unsafe { libc::tcgetattr(self.fd, tio.as_mut_ptr()) == 0 }
    }
}

impl Drop for SerialPort {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn serial_port_rejects_regular_files_and_symlinks() {
        let dir = std::env::temp_dir().join(format!("lantern-serial-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let regular = dir.join("not-a-tty.bin");
        fs::write(&regular, b"hello").unwrap();
        let err = SerialPort::open_115200(&regular, 1)
            .err()
            .expect("regular file must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let link = dir.join("symlink-tty");
        symlink(&regular, &link).unwrap();
        let link_err = SerialPort::open_115200(&link, 1)
            .err()
            .expect("symlink must fail");
        // O_NOFOLLOW yields ELOOP (or InvalidInput if resolved on exotic FS)
        assert!(
            link_err.raw_os_error() == Some(libc::ELOOP)
                || link_err.kind() == io::ErrorKind::InvalidInput
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
