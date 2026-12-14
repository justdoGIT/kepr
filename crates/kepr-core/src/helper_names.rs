//! Credential-helper identity shared with discovery. Legacy Docker names
//! are lookup candidates only. They do not identify a unique registry.
use sha2::{Digest, Sha256};

pub fn observed(value: &str) -> [u8; 32] {
    Sha256::digest(value.as_bytes()).into()
}

/// Keep explicit ports and bracketed IPv6 addresses. The Docker index URL
/// and its bare authority name the same registry.
pub fn registry_host(url: &str) -> Option<String> {
    let authority = match url.split_once("://") {
        Some((scheme, rest))
            if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http") =>
        {
            rest
        }
        Some(_) => return None,
        None => url,
    };
    let host = authority.split('/').next()?;
    if host.is_empty()
        || !host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-_:[]".contains(&c))
    {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

pub fn docker_name(host: &str) -> String {
    let mut name = String::with_capacity(72);
    name.push_str("DOCKER2_");
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in observed(host) {
        name.push(HEX[(b >> 4) as usize] as char);
        name.push(HEX[(b & 15) as usize] as char);
    }
    name
}

pub fn legacy_docker_name(host: &str) -> Option<String> {
    if host.len() > 128 - "DOCKER_".len() {
        return None;
    }
    let mut name = String::from("DOCKER_");
    name.extend(host.chars().map(|c| {
        if c.is_ascii_alphanumeric() {
            c.to_ascii_uppercase()
        } else {
            '_'
        }
    }));
    Some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_collisions_do_not_share_new_names() {
        for (a, b) in [
            ("registry.example.com", "registry-example.com"),
            ("localhost:5000", "localhost.5000"),
        ] {
            assert_eq!(legacy_docker_name(a), legacy_docker_name(b));
            assert_ne!(docker_name(a), docker_name(b));
        }
        let long = "x".repeat(200);
        assert!(legacy_docker_name(&long).is_none());
        assert!(docker_name(&long).len() <= 128);
    }

    #[test]
    fn registry_identity_includes_port_but_ignores_case_and_index_path() {
        assert_eq!(
            registry_host("https://INDEX.Docker.io/v1/"),
            registry_host("index.docker.io")
        );
        assert_ne!(
            registry_host("localhost:5000"),
            registry_host("localhost:5001")
        );
        assert_eq!(registry_host("[::1]:5000").as_deref(), Some("[::1]:5000"));
        for bad in [
            "",
            "https:///",
            "user@registry",
            "reg istry",
            "file://registry",
        ] {
            assert_eq!(registry_host(bad), None);
        }
    }
}
