//! Forward only the chosen display's MIT cookie, never an entire auth file.

use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use zeroize::Zeroizing;

const ERROR: &str = "--display x11 needs an owner-only, non-symlink Xauthority file with a local MIT-MAGIC-COOKIE-1 entry for DISPLAY";

pub(super) fn load(path: &Path, number: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let file = super::open(path, libc::O_RDONLY | libc::O_NONBLOCK)?;
    let m = file.metadata().map_err(|_| ERROR)?;
    // SAFETY: geteuid cannot fail.
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o077 != 0
        || m.nlink() != 1
        || m.len() > 65536
    {
        return Err(ERROR.into());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| ERROR)?;
    if bytes.len() > 65536 {
        return Err(ERROR.into());
    }
    select(&bytes, number).map_err(str::to_owned)
}

fn field<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, rest) = bytes.split_at_checked(2)?;
    let n = u16::from_be_bytes([length[0], length[1]]) as usize;
    let (value, rest) = rest.split_at_checked(n)?;
    *bytes = rest;
    Some(value)
}

fn select(mut bytes: &[u8], number: &str) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let mut result = None;
    while !bytes.is_empty() {
        let (family, rest) = bytes.split_at_checked(2).ok_or(ERROR)?;
        bytes = rest;
        let family = u16::from_be_bytes([family[0], family[1]]);
        let _address = field(&mut bytes).ok_or(ERROR)?;
        let display = field(&mut bytes).ok_or(ERROR)?;
        let protocol = field(&mut bytes).ok_or(ERROR)?;
        let cookie = field(&mut bytes).ok_or(ERROR)?;
        if matches!(family, 256 | 65535)
            && display == number.as_bytes()
            && protocol == b"MIT-MAGIC-COOKIE-1"
            && cookie.len() == 16
        {
            if result.is_some() {
                return Err("--display x11 found ambiguous authorization entries for DISPLAY");
            }
            // FamilyWild avoids depending on hostname resolution in the sandbox.
            let mut record = Zeroizing::new(vec![255, 255, 0, 0]);
            for value in [display, protocol, cookie] {
                record.extend_from_slice(&(value.len() as u16).to_be_bytes());
                record.extend_from_slice(value);
            }
            result = Some(record);
        }
    }
    result.ok_or(ERROR)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(family: u16, display: &[u8], protocol: &[u8], cookie: &[u8]) -> Vec<u8> {
        let mut bytes = family.to_be_bytes().to_vec();
        for value in [b"host".as_slice(), display, protocol, cookie] {
            bytes.extend_from_slice(&(value.len() as u16).to_be_bytes());
            bytes.extend_from_slice(value);
        }
        bytes
    }

    #[test]
    fn forwards_only_selected_local_cookie() {
        let other = record(256, b"1", b"MIT-MAGIC-COOKIE-1", &[1; 16]);
        let chosen = record(256, b"0", b"MIT-MAGIC-COOKIE-1", &[2; 16]);
        let bytes = [other, chosen].concat();
        let selected = select(&bytes, "0").unwrap();
        let mut expected = vec![255, 255, 0, 0];
        for value in [b"0".as_slice(), b"MIT-MAGIC-COOKIE-1", &[2; 16]] {
            expected.extend_from_slice(&(value.len() as u16).to_be_bytes());
            expected.extend_from_slice(value);
        }
        assert_eq!(selected.as_slice(), expected);
    }

    #[test]
    fn rejects_truncation_ambiguity_and_nonlocal_or_nonmit_auth() {
        let valid = record(256, b"0", b"MIT-MAGIC-COOKIE-1", &[2; 16]);
        for end in 0..valid.len() {
            assert!(select(&valid[..end], "0").is_err());
        }
        assert!(select(&[valid.clone(), valid].concat(), "0").is_err());
        for bytes in [
            record(0, b"0", b"MIT-MAGIC-COOKIE-1", &[2; 16]),
            record(256, b"0", b"other", &[2; 16]),
            record(256, b"0", b"MIT-MAGIC-COOKIE-1", &[2; 15]),
        ] {
            assert!(select(&bytes, "0").is_err());
        }
    }
}
