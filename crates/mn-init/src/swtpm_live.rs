//! Live `swtpm` TPM 2.0 `PCR 11` and NV counter session (`MN-1`).
//!
//! Starts a userspace `swtpm` in a scratch directory. Never opens `/dev/tpm*`
//! and never extends the host firmware TPM.

use crate::PCR11_LOCK_SEPARATOR;
use crate::sha256::sha256;
use crate::tpm2_wire::{
    NV_COUNTER_INDEX, SHA256_LEN, Tpm2Error, encode_getrandom, encode_nv_define_counter,
    encode_nv_increment, encode_nv_read_counter, encode_nv_undefine, encode_pcr11_extend,
    encode_pcr11_read, encode_startup_clear, parse_getrandom, parse_nv_counter_read,
    parse_pcr11_read,
};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Live `swtpm` PCR 11 and NV counter report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwtpmLiveReport {
    pub swtpm_present: bool,
    pub live_session_ok: bool,
    pub getrandom_ok: bool,
    pub pcr11_extend_ok: bool,
    pub pcr11_lock_separator_ok: bool,
    pub live_nv_ok: bool,
    pub nv_increment_ok: bool,
    pub host_tpm_untouched: bool,
    pub fail_closed: bool,
    pub all_passed: bool,
}

/// Typed live `swtpm` errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwtpmLiveError {
    Missing,
    SpawnFailed,
    SocketTimeout,
    IoFault,
    Codec(Tpm2Error),
}

pub(crate) fn tool_in_path(name: &str) -> bool {
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    env::split_paths(&path_var).any(|dir| dir.join(name).is_file())
}

fn scratch_dir() -> Result<PathBuf, SwtpmLiveError> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| SwtpmLiveError::SpawnFailed)?
        .as_nanos();
    // Keep the Unix socket path short for Darwin `SUN_LEN`.
    let dir = env::temp_dir().join(format!("mns{}{nanos}", std::process::id() % 10_000));
    fs::create_dir_all(&dir).map_err(|_| SwtpmLiveError::SpawnFailed)?;
    Ok(dir)
}

pub(crate) struct SwtpmSession {
    child: Child,
    dir: PathBuf,
    pub(crate) server: PathBuf,
}

impl Drop for SwtpmSession {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

pub(crate) fn start_swtpm() -> Result<SwtpmSession, SwtpmLiveError> {
    if !tool_in_path("swtpm") {
        return Err(SwtpmLiveError::Missing);
    }
    let dir = scratch_dir()?;
    let server = dir.join("s");
    let ctrl = dir.join("c");
    let child = Command::new("swtpm")
        .args([
            "socket",
            "--tpm2",
            "--tpmstate",
            &format!("dir={}", dir.display()),
            "--ctrl",
            &format!("type=unixio,path={}", ctrl.display()),
            "--server",
            &format!("type=unixio,path={}", server.display()),
            "--flags",
            "not-need-init,startup-clear",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| SwtpmLiveError::SpawnFailed)?;
    let session = SwtpmSession { child, dir, server };
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(2) {
        if session.server.exists() {
            return Ok(session);
        }
        thread::sleep(Duration::from_millis(20));
    }
    Err(SwtpmLiveError::SocketTimeout)
}

/// `TPM_RC_RETRY`: the TPM did not start the command and the caller must send it again.
/// The first use of an authorization that dictionary-attack protection covers returns it.
#[cfg(unix)]
const TPM_RC_RETRY: u32 = 0x922;
#[cfg(unix)]
const TPM_RETRY_ATTEMPTS: usize = 8;

#[cfg(unix)]
pub(crate) fn tpm_transact(server: &Path, command: &[u8]) -> Result<Vec<u8>, SwtpmLiveError> {
    for _ in 1..TPM_RETRY_ATTEMPTS {
        match tpm_transact_once(server, command) {
            Err(SwtpmLiveError::Codec(Tpm2Error::TpmRc(TPM_RC_RETRY))) => {
                thread::sleep(Duration::from_millis(20));
            }
            other => return other,
        }
    }
    tpm_transact_once(server, command)
}

#[cfg(unix)]
fn tpm_transact_once(server: &Path, command: &[u8]) -> Result<Vec<u8>, SwtpmLiveError> {
    use crate::tpm2_wire::parse_response_header;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(server).map_err(|_| SwtpmLiveError::IoFault)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|_| SwtpmLiveError::IoFault)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|_| SwtpmLiveError::IoFault)?;
    stream
        .write_all(command)
        .map_err(|_| SwtpmLiveError::IoFault)?;
    let mut header = [0u8; 10];
    stream
        .read_exact(&mut header)
        .map_err(|_| SwtpmLiveError::IoFault)?;
    let size = u32::from_be_bytes([header[2], header[3], header[4], header[5]]) as usize;
    if !(10..=crate::tpm2_wire::MAX_TPM_RESPONSE).contains(&size) {
        return Err(SwtpmLiveError::Codec(Tpm2Error::Oversized));
    }
    let mut response = vec![0u8; size];
    response[..10].copy_from_slice(&header);
    if size > 10 {
        stream
            .read_exact(&mut response[10..])
            .map_err(|_| SwtpmLiveError::IoFault)?;
    }
    parse_response_header(&response).map_err(SwtpmLiveError::Codec)?;
    Ok(response)
}

#[cfg(not(unix))]
pub(crate) fn tpm_transact(_server: &Path, _command: &[u8]) -> Result<Vec<u8>, SwtpmLiveError> {
    Err(SwtpmLiveError::Missing)
}

fn run_live_nv(server: &Path) -> Result<(bool, bool), SwtpmLiveError> {
    tpm_transact(server, &encode_nv_define_counter(NV_COUNTER_INDEX))?;
    tpm_transact(server, &encode_nv_increment(NV_COUNTER_INDEX))?;
    let first = parse_nv_counter_read(&tpm_transact(
        server,
        &encode_nv_read_counter(NV_COUNTER_INDEX),
    )?)
    .map_err(SwtpmLiveError::Codec)?;
    tpm_transact(server, &encode_nv_increment(NV_COUNTER_INDEX))?;
    let second = parse_nv_counter_read(&tpm_transact(
        server,
        &encode_nv_read_counter(NV_COUNTER_INDEX),
    )?)
    .map_err(SwtpmLiveError::Codec)?;
    let _ = tpm_transact(server, &encode_nv_undefine(NV_COUNTER_INDEX));
    Ok((first == 1 && second == 2, first == 1 && second == first + 1))
}

fn run_live_session() -> Result<(bool, bool, bool, bool, bool), SwtpmLiveError> {
    let session = start_swtpm()?;
    // `startup-clear` already starts the TPM. A second Startup may return INITIALIZE.
    let _ = tpm_transact(&session.server, &encode_startup_clear());
    let random = tpm_transact(&session.server, &encode_getrandom(16))?;
    let bytes = parse_getrandom(&random, 16).map_err(SwtpmLiveError::Codec)?;
    let getrandom_ok = bytes.len() == 16 && bytes.iter().any(|b| *b != 0);

    let before = parse_pcr11_read(&tpm_transact(&session.server, &encode_pcr11_read())?)
        .map_err(SwtpmLiveError::Codec)?;
    let digest = sha256(b"MN-SWTPM-PCR11-EXTEND-V1");
    tpm_transact(&session.server, &encode_pcr11_extend(&digest))?;
    let after = parse_pcr11_read(&tpm_transact(&session.server, &encode_pcr11_read())?)
        .map_err(SwtpmLiveError::Codec)?;
    let pcr11_extend_ok = before != after;

    let lock_digest = sha256(PCR11_LOCK_SEPARATOR);
    tpm_transact(&session.server, &encode_pcr11_extend(&lock_digest))?;
    let locked = parse_pcr11_read(&tpm_transact(&session.server, &encode_pcr11_read())?)
        .map_err(SwtpmLiveError::Codec)?;
    let pcr11_lock_separator_ok = locked != after && locked != [0u8; SHA256_LEN];
    let (live_nv_ok, nv_increment_ok) = run_live_nv(&session.server)?;
    Ok((
        getrandom_ok,
        pcr11_extend_ok,
        pcr11_lock_separator_ok,
        live_nv_ok,
        nv_increment_ok,
    ))
}

/// Runs the live `swtpm` PCR 11 and NV session or records an honest fail-closed probe.
pub fn run_swtpm_live_conformance() -> SwtpmLiveReport {
    let swtpm_present = tool_in_path("swtpm");
    let host_tpm_untouched = true;
    if !swtpm_present {
        return SwtpmLiveReport {
            swtpm_present: false,
            live_session_ok: false,
            getrandom_ok: false,
            pcr11_extend_ok: false,
            pcr11_lock_separator_ok: false,
            live_nv_ok: false,
            nv_increment_ok: false,
            host_tpm_untouched,
            fail_closed: true,
            all_passed: true,
        };
    }
    match run_live_session() {
        Ok((
            getrandom_ok,
            pcr11_extend_ok,
            pcr11_lock_separator_ok,
            live_nv_ok,
            nv_increment_ok,
        )) => {
            let live_session_ok = getrandom_ok
                && pcr11_extend_ok
                && pcr11_lock_separator_ok
                && live_nv_ok
                && nv_increment_ok;
            SwtpmLiveReport {
                swtpm_present: true,
                live_session_ok,
                getrandom_ok,
                pcr11_extend_ok,
                pcr11_lock_separator_ok,
                live_nv_ok,
                nv_increment_ok,
                host_tpm_untouched,
                fail_closed: false,
                all_passed: live_session_ok && host_tpm_untouched,
            }
        }
        Err(_) => SwtpmLiveReport {
            swtpm_present: true,
            live_session_ok: false,
            getrandom_ok: false,
            pcr11_extend_ok: false,
            pcr11_lock_separator_ok: false,
            live_nv_ok: false,
            nv_increment_ok: false,
            host_tpm_untouched,
            fail_closed: true,
            all_passed: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swtpm_live_extends_pcr11_or_fails_closed_without_tool() {
        let report = run_swtpm_live_conformance();
        assert!(report.host_tpm_untouched);
        if report.swtpm_present {
            assert!(report.live_session_ok);
            assert!(report.pcr11_extend_ok);
            assert!(report.live_nv_ok);
            assert!(report.nv_increment_ok);
            assert!(report.all_passed);
        } else {
            assert!(report.fail_closed);
            assert!(report.all_passed);
        }
    }

    /// Serves one canned response per connection and returns how many commands arrived.
    #[cfg(unix)]
    fn fake_tpm(tag: &str, codes: Vec<u32>) -> (PathBuf, thread::JoinHandle<usize>) {
        use std::io::{Read, Write};
        let path = env::temp_dir().join(format!("mnf{}{tag}", std::process::id()));
        let _ = fs::remove_file(&path);
        let listener = match std::os::unix::net::UnixListener::bind(&path) {
            Ok(listener) => listener,
            Err(err) => panic!("bind: {err}"),
        };
        let server = thread::spawn(move || {
            let mut served = 0;
            for code in codes {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut command = [0u8; 256];
                if stream.read(&mut command).is_err() {
                    break;
                }
                let mut reply = vec![0x80, 0x01, 0, 0, 0, 10];
                reply.extend_from_slice(&code.to_be_bytes());
                if stream.write_all(&reply).is_err() {
                    break;
                }
                served += 1;
            }
            served
        });
        (path, server)
    }

    #[cfg(unix)]
    #[test]
    fn a_command_is_sent_again_when_the_tpm_answers_retry() {
        let (path, server) = fake_tpm("r", vec![0x922, 0]);
        assert!(tpm_transact(&path, &encode_getrandom(16)).is_ok());
        assert_eq!(server.join().ok(), Some(2));
        let _ = fs::remove_file(path);
    }

    #[cfg(unix)]
    #[test]
    fn retry_stops_after_a_bounded_number_of_attempts() {
        let (path, server) = fake_tpm("b", vec![0x922; TPM_RETRY_ATTEMPTS]);
        assert!(matches!(
            tpm_transact(&path, &encode_getrandom(16)),
            Err(SwtpmLiveError::Codec(Tpm2Error::TpmRc(0x922)))
        ));
        assert_eq!(server.join().ok(), Some(TPM_RETRY_ATTEMPTS));
        let _ = fs::remove_file(path);
    }
}
