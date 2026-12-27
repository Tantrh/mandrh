//! `virtio-vsock` credential-proxy airlock, SSRF filter, and response secret redaction.

use crate::MembraneMode;
use crate::firecracker::MIN_GUEST_VSOCK_CID;

/// Maximum credential grants registered inside one host [`ProxyAirlock`].
pub const MAX_PROXY_POLICIES: usize = 64;

/// Maximum guest HTTP header entries permitted on a proxied request.
pub const MAX_HEADER_COUNT: usize = 32;

/// Maximum request body size permitted through the credential-proxy airlock (`64 KiB`).
pub const MAX_BODY_BYTES: usize = 64 * 1024;

const FORBIDDEN_ENV_PATTERNS: &[&str] = &[
    "_API_KEY",
    "_SECRET",
    "_TOKEN",
    "PRIVATE_KEY",
    "SSH_AUTH_SOCK",
    "AWS_ACCESS_KEY_ID",
];

const FORBIDDEN_GUEST_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "cookie",
];

/// Typed errors emitted by the host-side `virtio-vsock` credential-proxy airlock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyAirlockError {
    InvalidGuestCid,
    InvalidVsockPort,
    AirgapSealedBlocked,
    UnknownCredentialHandle,
    DuplicateCredentialHandle,
    PolicyLimitExceeded,
    HostNotAllowed,
    SsrfTargetBlocked,
    MethodNotAllowed,
    PathPrefixNotAllowed,
    AmbientSecretForbidden,
    GuestAuthHeaderSmuggling,
    BodyTooLarge,
    InvalidPolicy,
}

/// Permitted HTTP verbs for host-injected proxy requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

/// Scoped host credential grant bound to one guest microVM `(cid, port)` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialGrant {
    pub handle: String,
    pub bound_cid: u32,
    pub bound_port: u32,
    pub allowed_host: String,
    pub allowed_path_prefix: String,
    pub allowed_methods: Vec<HttpMethod>,
    pub inject_header_name: String,
    pub secret_value: String,
}

/// Guest HTTP request submitted over `virtio-vsock` using an opaque credential handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestProxyRequest {
    pub guest_cid: u32,
    pub vsock_port: u32,
    pub mode: MembraneMode,
    pub cred_handle: String,
    pub method: HttpMethod,
    pub target_host: String,
    pub target_path: String,
    pub guest_headers: Vec<(String, String)>,
    pub body_len: usize,
}

/// Authorized outbound request prepared by the host with a single injected secret header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostInjectedRequest {
    pub target_host: String,
    pub target_path: String,
    pub method: HttpMethod,
    pub injected_header: (String, String),
}

/// Host-side credential injector that keeps raw secrets outside guest microVMs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyAirlock {
    grants: Vec<CredentialGrant>,
}

/// Measured conformance report covering the credential-proxy airlock invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyAirlockConformanceReport {
    pub ambient_env_blocked: bool,
    pub airgap_sealed_blocked: bool,
    pub ssrf_and_host_allowlist_enforced: bool,
    pub header_smuggling_blocked: bool,
    pub response_secret_redacted: bool,
    pub all_passed: bool,
}

fn strip_host_and_port(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (addr, tail) = rest.split_once(']')?;
        if !tail.is_empty() && !tail.starts_with(':') {
            return None;
        }
        return Some(addr.to_owned());
    }
    if let Some((host, port)) = trimmed.split_once(':')
        && !port.contains(':')
    {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return Some(host.to_owned());
    }
    Some(trimmed)
}

fn is_private_ipv4(host: &str) -> bool {
    let mut parts = host.split('.');
    let (Some(a), Some(b), Some(c), Some(d), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    let (Ok(o1), Ok(o2), Ok(_o3), Ok(_o4)) = (
        a.parse::<u8>(),
        b.parse::<u8>(),
        c.parse::<u8>(),
        d.parse::<u8>(),
    ) else {
        return false;
    };
    o1 == 0
        || o1 == 10
        || o1 == 127
        || (o1 == 169 && o2 == 254)
        || (o1 == 172 && (16..=31).contains(&o2))
        || (o1 == 192 && o2 == 168)
}

/// Returns `true` if `host` targets loopback, link-local, metadata, private CIDR, or invalid text.
pub fn is_ssrf_host(host: &str) -> bool {
    let Some(clean) = strip_host_and_port(host) else {
        return true;
    };
    if clean.is_empty()
        || clean == "localhost"
        || clean.ends_with(".localhost")
        || clean == "metadata.google.internal"
        || clean == "::1"
        || clean == "::"
        || clean.starts_with("fe80:")
        || clean.starts_with("fc") && clean.contains(':')
        || clean.starts_with("fd") && clean.contains(':')
    {
        return true;
    }
    is_private_ipv4(&clean)
}

/// Fails closed when guest environment variable names carry ambient secret markers.
pub fn validate_guest_env(env_keys: &[&str]) -> Result<(), ProxyAirlockError> {
    for key in env_keys {
        let upper = key.trim().to_ascii_uppercase();
        if FORBIDDEN_ENV_PATTERNS.iter().any(|pat| upper.contains(pat)) {
            return Err(ProxyAirlockError::AmbientSecretForbidden);
        }
    }
    Ok(())
}

fn valid_handle(handle: &str) -> bool {
    !handle.is_empty()
        && handle.len() <= 64
        && handle
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

impl ProxyAirlock {
    /// Creates an empty host credential-proxy airlock.
    pub fn new() -> Self {
        Self { grants: Vec::new() }
    }

    /// Registers a validated `(cid, port)`-scoped credential grant.
    pub fn register_grant(&mut self, mut grant: CredentialGrant) -> Result<(), ProxyAirlockError> {
        if self.grants.len() >= MAX_PROXY_POLICIES {
            return Err(ProxyAirlockError::PolicyLimitExceeded);
        }
        if grant.bound_cid < MIN_GUEST_VSOCK_CID {
            return Err(ProxyAirlockError::InvalidGuestCid);
        }
        if grant.bound_port == 0 {
            return Err(ProxyAirlockError::InvalidVsockPort);
        }
        if !valid_handle(&grant.handle) {
            return Err(ProxyAirlockError::InvalidPolicy);
        }
        if self.grants.iter().any(|g| g.handle == grant.handle) {
            return Err(ProxyAirlockError::DuplicateCredentialHandle);
        }
        if is_ssrf_host(&grant.allowed_host) {
            return Err(ProxyAirlockError::SsrfTargetBlocked);
        }
        if !grant.allowed_path_prefix.starts_with('/')
            || grant.allowed_path_prefix.contains("..")
            || grant.allowed_methods.is_empty()
            || grant.inject_header_name.trim().is_empty()
            || grant.secret_value.is_empty()
        {
            return Err(ProxyAirlockError::InvalidPolicy);
        }
        grant.allowed_host = grant.allowed_host.trim().to_ascii_lowercase();
        grant.inject_header_name = grant.inject_header_name.trim().to_owned();
        self.grants.push(grant);
        Ok(())
    }

    /// Authorizes one guest request and injects the single host-owned secret header.
    pub fn authorize_and_inject(
        &self,
        req: &GuestProxyRequest,
    ) -> Result<HostInjectedRequest, ProxyAirlockError> {
        if !matches!(req.mode, MembraneMode::WinningCommitReplay) {
            return Err(ProxyAirlockError::AirgapSealedBlocked);
        }
        if req.guest_cid < MIN_GUEST_VSOCK_CID {
            return Err(ProxyAirlockError::InvalidGuestCid);
        }
        if req.vsock_port == 0 {
            return Err(ProxyAirlockError::InvalidVsockPort);
        }
        if req.body_len > MAX_BODY_BYTES {
            return Err(ProxyAirlockError::BodyTooLarge);
        }
        if req.guest_headers.len() > MAX_HEADER_COUNT {
            return Err(ProxyAirlockError::GuestAuthHeaderSmuggling);
        }
        for (name, _) in &req.guest_headers {
            let lower = name.trim().to_ascii_lowercase();
            if FORBIDDEN_GUEST_HEADERS.contains(&lower.as_str()) {
                return Err(ProxyAirlockError::GuestAuthHeaderSmuggling);
            }
        }
        let Some(grant) = self.grants.iter().find(|g| {
            g.handle == req.cred_handle
                && g.bound_cid == req.guest_cid
                && g.bound_port == req.vsock_port
        }) else {
            return Err(ProxyAirlockError::UnknownCredentialHandle);
        };
        let inject_lower = grant.inject_header_name.to_ascii_lowercase();
        if req
            .guest_headers
            .iter()
            .any(|(name, _)| name.trim().to_ascii_lowercase() == inject_lower)
        {
            return Err(ProxyAirlockError::GuestAuthHeaderSmuggling);
        }
        if is_ssrf_host(&req.target_host) {
            return Err(ProxyAirlockError::SsrfTargetBlocked);
        }
        let target_host = req.target_host.trim().to_ascii_lowercase();
        if target_host != grant.allowed_host {
            return Err(ProxyAirlockError::HostNotAllowed);
        }
        if !req.target_path.starts_with(&grant.allowed_path_prefix)
            || req.target_path.contains("..")
        {
            return Err(ProxyAirlockError::PathPrefixNotAllowed);
        }
        if !grant.allowed_methods.contains(&req.method) {
            return Err(ProxyAirlockError::MethodNotAllowed);
        }
        Ok(HostInjectedRequest {
            target_host,
            target_path: req.target_path.clone(),
            method: req.method,
            injected_header: (grant.inject_header_name.clone(), grant.secret_value.clone()),
        })
    }

    /// Scrubs all registered host secret values before returning upstream bytes to a guest.
    pub fn redact_response_for_guest(&self, raw_response: &str) -> String {
        let mut out = raw_response.to_owned();
        for grant in &self.grants {
            if !grant.secret_value.is_empty() && out.contains(&grant.secret_value) {
                out = out.replace(&grant.secret_value, "[REDACTED]");
            }
        }
        out
    }
}

/// Runs deterministic credential-proxy airlock, SSRF, smuggling, and redaction checks.
pub fn run_proxy_airlock_conformance() -> ProxyAirlockConformanceReport {
    let ambient_env_blocked = validate_guest_env(&["PATH", "HOME", "LANG"]).is_ok()
        && validate_guest_env(&["SERVICE_API_KEY"])
            == Err(ProxyAirlockError::AmbientSecretForbidden)
        && validate_guest_env(&["SSH_AUTH_SOCK"]) == Err(ProxyAirlockError::AmbientSecretForbidden);

    let mut airlock = ProxyAirlock::new();
    let secret = "mn-host-only-credential-9f8e7d";
    let grant_ok = airlock
        .register_grant(CredentialGrant {
            handle: "docs-read".to_owned(),
            bound_cid: 3,
            bound_port: 5000,
            allowed_host: "api.example.invalid".to_owned(),
            allowed_path_prefix: "/v1/".to_owned(),
            allowed_methods: vec![HttpMethod::Get, HttpMethod::Post],
            inject_header_name: "Authorization".to_owned(),
            secret_value: secret.to_owned(),
        })
        .is_ok();

    let base_req = GuestProxyRequest {
        guest_cid: 3,
        vsock_port: 5000,
        mode: MembraneMode::WinningCommitReplay,
        cred_handle: "docs-read".to_owned(),
        method: HttpMethod::Get,
        target_host: "api.example.invalid".to_owned(),
        target_path: "/v1/status".to_owned(),
        guest_headers: vec![("accept".to_owned(), "application/json".to_owned())],
        body_len: 0,
    };

    let airgap_sealed_blocked = grant_ok
        && airlock.authorize_and_inject(&GuestProxyRequest {
            mode: MembraneMode::AirgapLocalSealed,
            ..base_req.clone()
        }) == Err(ProxyAirlockError::AirgapSealedBlocked);

    let ssrf_and_host_allowlist_enforced = [
        "169.254.169.254",
        "127.0.0.1",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.1",
        "::1",
        "localhost",
    ]
    .iter()
    .all(|bad| {
        airlock.authorize_and_inject(&GuestProxyRequest {
            target_host: (*bad).to_owned(),
            ..base_req.clone()
        }) == Err(ProxyAirlockError::SsrfTargetBlocked)
    }) && airlock.authorize_and_inject(&GuestProxyRequest {
        target_host: "other.example.invalid".to_owned(),
        ..base_req.clone()
    }) == Err(ProxyAirlockError::HostNotAllowed)
        && airlock.authorize_and_inject(&base_req).is_ok_and(|out| {
            out.injected_header.0 == "Authorization" && out.injected_header.1 == secret
        });

    let header_smuggling_blocked = airlock.authorize_and_inject(&GuestProxyRequest {
        guest_headers: vec![("Authorization".to_owned(), "Bearer spoof".to_owned())],
        ..base_req.clone()
    }) == Err(ProxyAirlockError::GuestAuthHeaderSmuggling);

    let echoed = format!("echoed={secret};status=ok");
    let redacted = airlock.redact_response_for_guest(&echoed);
    let response_secret_redacted = !redacted.contains(secret) && redacted.contains("[REDACTED]");

    let all_passed = ambient_env_blocked
        && airgap_sealed_blocked
        && ssrf_and_host_allowlist_enforced
        && header_smuggling_blocked
        && response_secret_redacted;

    ProxyAirlockConformanceReport {
        ambient_env_blocked,
        airgap_sealed_blocked,
        ssrf_and_host_allowlist_enforced,
        header_smuggling_blocked,
        response_secret_redacted,
        all_passed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_grant(handle: &str) -> CredentialGrant {
        CredentialGrant {
            handle: handle.to_owned(),
            bound_cid: 3,
            bound_port: 5000,
            allowed_host: "api.example.invalid".to_owned(),
            allowed_path_prefix: "/v1/".to_owned(),
            allowed_methods: vec![HttpMethod::Get],
            inject_header_name: "X-Custom-Cred".to_owned(),
            secret_value: "opaque-value-1".to_owned(),
        }
    }

    #[test]
    fn covers_every_proxy_error_and_ssrf_edge_case() -> Result<(), ProxyAirlockError> {
        let mut airlock = ProxyAirlock::new();
        assert_eq!(
            airlock.register_grant(CredentialGrant {
                bound_cid: 2,
                ..sample_grant("bad-cid")
            }),
            Err(ProxyAirlockError::InvalidGuestCid)
        );
        assert_eq!(
            airlock.register_grant(CredentialGrant {
                bound_port: 0,
                ..sample_grant("bad-port")
            }),
            Err(ProxyAirlockError::InvalidVsockPort)
        );
        assert_eq!(
            airlock.register_grant(CredentialGrant {
                handle: "BAD HANDLE".to_owned(),
                ..sample_grant("ok")
            }),
            Err(ProxyAirlockError::InvalidPolicy)
        );
        assert_eq!(
            airlock.register_grant(CredentialGrant {
                allowed_host: "[::1]:443".to_owned(),
                ..sample_grant("ssrf")
            }),
            Err(ProxyAirlockError::SsrfTargetBlocked)
        );
        assert!(is_ssrf_host("127.0.0.1:8080"));
        assert!(is_ssrf_host("fd00::1"));
        assert!(is_ssrf_host("fe80::1"));
        assert!(is_ssrf_host("0.0.0.0"));
        assert!(is_ssrf_host("foo.localhost"));
        assert!(!is_ssrf_host("api.example.invalid:443"));

        airlock.register_grant(sample_grant("g1"))?;
        assert_eq!(
            airlock.register_grant(sample_grant("g1")),
            Err(ProxyAirlockError::DuplicateCredentialHandle)
        );

        let base = GuestProxyRequest {
            guest_cid: 3,
            vsock_port: 5000,
            mode: MembraneMode::WinningCommitReplay,
            cred_handle: "g1".to_owned(),
            method: HttpMethod::Get,
            target_host: "api.example.invalid".to_owned(),
            target_path: "/v1/items".to_owned(),
            guest_headers: Vec::new(),
            body_len: 0,
        };
        assert_eq!(
            airlock.authorize_and_inject(&GuestProxyRequest {
                guest_cid: 4,
                ..base.clone()
            }),
            Err(ProxyAirlockError::UnknownCredentialHandle)
        );
        assert_eq!(
            airlock.authorize_and_inject(&GuestProxyRequest {
                body_len: MAX_BODY_BYTES + 1,
                ..base.clone()
            }),
            Err(ProxyAirlockError::BodyTooLarge)
        );
        assert_eq!(
            airlock.authorize_and_inject(&GuestProxyRequest {
                guest_headers: vec![("x-custom-cred".to_owned(), "fake".to_owned())],
                ..base.clone()
            }),
            Err(ProxyAirlockError::GuestAuthHeaderSmuggling)
        );
        assert_eq!(
            airlock.authorize_and_inject(&GuestProxyRequest {
                target_path: "/v1/../admin".to_owned(),
                ..base.clone()
            }),
            Err(ProxyAirlockError::PathPrefixNotAllowed)
        );
        assert_eq!(
            airlock.authorize_and_inject(&GuestProxyRequest {
                method: HttpMethod::Delete,
                ..base.clone()
            }),
            Err(ProxyAirlockError::MethodNotAllowed)
        );

        let mut full = ProxyAirlock::new();
        for idx in 0..MAX_PROXY_POLICIES {
            full.register_grant(sample_grant(&format!("h-{idx}")))?;
        }
        assert_eq!(
            full.register_grant(sample_grant("overflow")),
            Err(ProxyAirlockError::PolicyLimitExceeded)
        );

        let report = run_proxy_airlock_conformance();
        assert!(report.all_passed);
        Ok(())
    }
}
