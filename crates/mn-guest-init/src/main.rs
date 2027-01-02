//! Minimal static PID 1 for the Mandrh guest rootfs.

use std::io::{self, Write};

/// Line that the boot check waits for on the serial console.
const READY_MARKER: &str = "mandrh-guest: ready";

fn announce(console: &mut impl Write) -> io::Result<()> {
    writeln!(console, "{READY_MARKER}")?;
    console.flush()
}

fn main() {
    // The kernel connects standard output of PID 1 to the serial console.
    if let Err(err) = announce(&mut io::stdout().lock()) {
        eprintln!("mandrh-guest: console write failed: {err}");
    }
    // PID 1 must not exit: the kernel panics if it does.
    loop {
        std::thread::park();
    }
}

#[cfg(test)]
mod tests {
    use super::{READY_MARKER, announce};
    use std::io::{self, Write};

    #[test]
    fn writes_exactly_the_marker_line() -> io::Result<()> {
        let mut console = Vec::new();
        announce(&mut console)?;
        assert_eq!(console, b"mandrh-guest: ready\n");
        assert_eq!(READY_MARKER, "mandrh-guest: ready");
        Ok(())
    }

    #[test]
    fn reports_a_console_write_failure() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let kind = announce(&mut Broken).map_err(|err| err.kind());
        assert_eq!(kind, Err(io::ErrorKind::BrokenPipe));
    }
}
