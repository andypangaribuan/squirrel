/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! The keys that sign sq releases, and the check of a signature made with them.
//!
//! `./.taskfile upload` signs the checksums of a release with `ssh-keygen -Y sign`, using an ed25519 key that exists
//! only on the machines that publish. The public half is a line in `src/release_key.pub`, built into sq. So somebody who
//! gets into the GitHub account can replace the files of a release together with their checksums, but can't sign them.
//!
//! The format (SSHSIG) is described in `PROTOCOL.sshsig` of OpenSSH. sq reads it itself, because a server doesn't
//! always have `ssh-keygen`, and reads only what a release uses: ed25519 keys.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use ed25519_compact::{PublicKey, Signature};
use sha2::{Digest, Sha256, Sha512};

/// What a signature is made for (`ssh-keygen -Y sign -n …`). One made with the same key for anything else is refused.
const NAMESPACE: &str = "squirrel-release";

const EMBEDDED: &str = include_str!("../release_key.pub");

const KEY_TYPE: &[u8] = b"ssh-ed25519";
const MAGIC: &[u8] = b"SSHSIG";
const FORMAT_VERSION: u32 = 1;
const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const END: &str = "-----END SSH SIGNATURE-----";

/// An ed25519 public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key([u8; 32]);

impl Key {
    /// From its SSH encoding: the key type, then the key. `None` for any other kind of key, and for 32 bytes that are
    /// not a usable key.
    fn from_ssh(encoded: &[u8]) -> Option<Key> {
        let mut r = Reader(encoded);
        let (kind, key) = (r.string()?, r.string()?);
        let key: [u8; 32] = key.try_into().ok()?;
        (kind == KEY_TYPE && r.at_end() && PublicKey::new(key).validate().is_ok()).then_some(Key(key))
    }

    /// `SHA256:…`, the way `ssh-keygen -l` shows it.
    pub fn fingerprint(&self) -> String {
        let mut encoded = Vec::new();
        put_string(&mut encoded, KEY_TYPE);
        put_string(&mut encoded, &self.0);
        format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(&encoded)))
    }
}

/// The keys built into this sq. None: releases were not signed yet when it was built.
pub fn embedded() -> Result<Vec<Key>, String> {
    parse_keys(EMBEDDED)
        .map_err(|line| format!("line {} of src/release_key.pub is not an ed25519 public key: this sq was built wrong", line))
}

/// One OpenSSH public key per line, `#` starts a comment line. A line that is anything else is an error (its number),
/// not skipped: a typo must not turn the check off.
fn parse_keys(text: &str) -> Result<Vec<Key>, usize> {
    let mut keys = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut words = line.split_whitespace();
        let key = match (words.next(), words.next()) {
            (Some(kind), Some(encoded)) if kind.as_bytes() == KEY_TYPE => {
                STANDARD.decode(encoded).ok().and_then(|bytes| Key::from_ssh(&bytes))
            }
            _ => None,
        };
        keys.push(key.ok_or(i + 1)?);
    }
    Ok(keys)
}

/// Check `file` against `signatures`, the output of `ssh-keygen -Y sign`. There may be more than one signature: a
/// release is signed with the old and the new key while the key is being replaced, and one that is right is enough.
/// Returns the key that signed it, or why none counts.
pub fn verify<'a>(keys: &'a [Key], file: &[u8], signatures: &str) -> Result<&'a Key, String> {
    let mut reasons: Vec<String> = Vec::new();
    for armored in signatures.split(BEGIN).skip(1) {
        match verify_one(keys, file, armored.split(END).next().unwrap_or_default()) {
            Ok(key) => return Ok(key),
            Err(reason) if reasons.contains(&reason) => {}
            Err(reason) => reasons.push(reason),
        }
    }
    Err(if reasons.is_empty() { "there is no signature in it".to_string() } else { reasons.join("; ") })
}

fn verify_one<'a>(keys: &'a [Key], file: &[u8], armored: &str) -> Result<&'a Key, String> {
    let damaged = || "the signature is damaged".to_string();
    let base64: String = armored.split_whitespace().collect();
    let bytes = STANDARD.decode(base64).map_err(|_| damaged())?;

    let mut r = Reader(&bytes);
    if r.take(MAGIC.len()) != Some(MAGIC) {
        return Err(damaged());
    }
    let version = r.u32().ok_or_else(damaged)?;
    if version != FORMAT_VERSION {
        return Err(format!("this sq can't read version {} of the signature format", version));
    }
    let mut field = || r.string().ok_or_else(damaged);
    let (key, namespace, reserved, hash_name, signature) = (field()?, field()?, field()?, field()?, field()?);
    if !r.at_end() {
        return Err(damaged());
    }

    if namespace != NAMESPACE.as_bytes() {
        // the text comes from the file: never print its control characters
        let other = String::from_utf8_lossy(namespace).escape_debug().to_string();
        return Err(format!("the signature was made for \"{}\", not for a release of sq", other));
    }
    let signer = Key::from_ssh(key).ok_or("the signature was not made with an ed25519 key")?;
    let key = keys
        .iter()
        .find(|k| **k == signer)
        .ok_or_else(|| format!("the signature was made with a key this sq does not know ({})", signer.fingerprint()))?;

    let digest = match hash_name {
        b"sha512" => Sha512::digest(file).to_vec(),
        b"sha256" => Sha256::digest(file).to_vec(),
        _ => return Err(damaged()),
    };
    let mut signed = MAGIC.to_vec();
    for part in [namespace, reserved, hash_name, &digest] {
        put_string(&mut signed, part);
    }

    let mut r = Reader(signature);
    let (kind, raw) = (r.string().ok_or_else(damaged)?, r.string().ok_or_else(damaged)?);
    let raw = Signature::from_slice(raw).map_err(|_| damaged())?;
    if kind != KEY_TYPE || !r.at_end() {
        return Err(damaged());
    }
    PublicKey::new(key.0)
        .verify(&signed, &raw)
        .map_err(|_| "the signature does not fit: the file or the signature was changed after signing".to_string())?;
    Ok(key)
}

/// Reads the SSH wire format: big-endian numbers, and strings after their length.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(head)
    }

    fn u32(&mut self) -> Option<u32> {
        self.take(4)?.try_into().ok().map(u32::from_be_bytes)
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()?;
        self.take(usize::try_from(len).ok()?)
    }

    fn at_end(&self) -> bool {
        self.0.is_empty()
    }
}

fn put_string(out: &mut Vec<u8>, part: &[u8]) {
    out.extend((part.len() as u32).to_be_bytes());
    out.extend(part);
}

/// Signs the way `ssh-keygen -Y sign` does, so that tests can sign any file (and make any mistake).
#[cfg(test)]
pub mod testing {
    use super::*;
    use ed25519_compact::{KeyPair, Seed};
    use std::io;
    use std::path::Path;
    use std::process::{Command, Output, Stdio};

    pub struct Signer {
        pub pair: KeyPair,
        pub version: u32,
        pub namespace: &'static str,
        pub reserved: &'static str,
        pub hash_name: &'static str,
    }

    impl Signer {
        /// A throwaway key; the same `id` always gives the same one.
        pub fn new(id: u8) -> Signer {
            let pair = KeyPair::from_seed(Seed::new([id; 32]));
            Signer { pair, version: FORMAT_VERSION, namespace: NAMESPACE, reserved: "", hash_name: "sha512" }
        }

        pub fn key(&self) -> Key {
            Key(*self.pair.pk)
        }

        /// The signature before it is armored.
        pub fn sign_raw(&self, file: &[u8]) -> Vec<u8> {
            let digest = if self.hash_name == "sha256" { Sha256::digest(file).to_vec() } else { Sha512::digest(file).to_vec() };
            let mut signed = MAGIC.to_vec();
            for part in [self.namespace.as_bytes(), self.reserved.as_bytes(), self.hash_name.as_bytes(), &digest] {
                put_string(&mut signed, part);
            }
            let (mut key, mut signature) = (Vec::new(), Vec::new());
            put_string(&mut key, KEY_TYPE);
            put_string(&mut key, &self.pair.pk[..]);
            put_string(&mut signature, KEY_TYPE);
            put_string(&mut signature, &self.pair.sk.sign(&signed, None)[..]);

            let mut out = MAGIC.to_vec();
            out.extend(self.version.to_be_bytes());
            for part in [&key[..], self.namespace.as_bytes(), self.reserved.as_bytes(), self.hash_name.as_bytes(), &signature] {
                put_string(&mut out, part);
            }
            out
        }

        pub fn sign(&self, file: &[u8]) -> String {
            armor(&self.sign_raw(file))
        }
    }

    pub fn armor(raw: &[u8]) -> String {
        format!("{}\n{}\n{}\n", BEGIN, STANDARD.encode(raw), END)
    }

    /// Run the ssh-keygen of this machine in `dir`.
    pub fn ssh_keygen(dir: &Path, args: &[&str]) -> io::Result<Output> {
        Command::new("ssh-keygen").current_dir(dir).args(args).stdin(Stdio::null()).output()
    }

    /// A throwaway key made by ssh-keygen: the files `name` and `name.pub` in `dir`. `None`, and the reason on stderr,
    /// when this machine has no ssh-keygen that can sign files: the test is skipped then.
    pub fn ssh_keygen_key(dir: &Path, name: &str) -> Option<Key> {
        let made = match ssh_keygen(dir, &["-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", name]) {
            Ok(made) => made,
            Err(e) => {
                eprintln!("skipped: ssh-keygen is not installed here ({})", e);
                return None;
            }
        };
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
        std::fs::write(dir.join("try"), "try").unwrap();
        let signed = ssh_keygen(dir, &["-Y", "sign", "-n", "try", "-f", name, "try"]).unwrap();
        if !signed.status.success() {
            eprintln!("skipped: this ssh-keygen can't sign files (OpenSSH 8.1 and later can): {}", String::from_utf8_lossy(&signed.stderr));
            return None;
        }
        let mut keys = parse_keys(&std::fs::read_to_string(dir.join(name).with_extension("pub")).unwrap()).unwrap();
        keys.pop()
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{Signer, armor, ssh_keygen, ssh_keygen_key};
    use super::*;

    // Made with ssh-keygen (OpenSSH 10.0) and two throwaway keys: `ssh-keygen -Y sign -n squirrel-release -f one FILE`.
    const ONE: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFxczBojc5OedjNSR5MzNSpuMOqg0RdilB9RRBZdtlXH squirrel-release";
    const TWO: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBYVdp82s68nfTM4CwpR8HvuhfcJeMkg+HqIFTauQhRi squirrel-release";
    const FILE: &str = "# sq 3.0.0\nba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  sq-linux-x86_64\n";
    const BY_ONE: &str = "-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgXFzMGiNzk552M1JHkzM1Km4w6q
DRF2KUH1FEFl22VccAAAAQc3F1aXJyZWwtcmVsZWFzZQAAAAAAAAAGc2hhNTEyAAAAUwAA
AAtzc2gtZWQyNTUxOQAAAEA6qGVoRxrWp6z8s5PBCqVqIrX/zJ5+BPhwYs8ZPPVgAHUEv4
OQWGStKSMj2KtIA6p2Bm4CoTE0PMtKrd5CHfAI
-----END SSH SIGNATURE-----
";
    /// `-O hashalg=sha256`
    const BY_ONE_SHA256: &str = "-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgXFzMGiNzk552M1JHkzM1Km4w6q
DRF2KUH1FEFl22VccAAAAQc3F1aXJyZWwtcmVsZWFzZQAAAAAAAAAGc2hhMjU2AAAAUwAA
AAtzc2gtZWQyNTUxOQAAAEAXoxnRilmV3zl3QLIIXW8xUc5POrp9C1O2Smyrt/c6JVmDPw
j5Zx9rlqxXyR2HqY3um1GfygrQ6oHnhNViwQgJ
-----END SSH SIGNATURE-----
";
    /// `-n file`
    const BY_ONE_OTHER_NAMESPACE: &str = "-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgXFzMGiNzk552M1JHkzM1Km4w6q
DRF2KUH1FEFl22VccAAAAEZmlsZQAAAAAAAAAGc2hhNTEyAAAAUwAAAAtzc2gtZWQyNTUx
OQAAAEBexiJSHADs/gsdDFuReyFRP7rgoc125F0IZkkP98lSD39pQC6nljJS8zHRYw4tfo
DVr4UMIgFJwJX2yi/9kLYD
-----END SSH SIGNATURE-----
";
    const BY_TWO: &str = "-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgFhV2nzazryd9MzgLClHwe+6F9w
l4ySD4eogVNq5CFGIAAAAQc3F1aXJyZWwtcmVsZWFzZQAAAAAAAAAGc2hhNTEyAAAAUwAA
AAtzc2gtZWQyNTUxOQAAAEBniRihVyIPg8y8cWpjx8Y4f14q+9ObUAgJYe0ShmxS2YNS2x
nC5fTfD57Xs5avh6aPCTiI40E17x9ktTnpVkQO
-----END SSH SIGNATURE-----
";
    /// Made with an ECDSA key.
    const BY_ECDSA: &str = "-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAGgAAAATZWNkc2Etc2hhMi1uaXN0cDI1NgAAAAhuaXN0cDI1NgAAAE
EEkgBKS1lSYloDkiR4+3ymjoBwepl1wRoc5sLp4qnbA2AedkilVWYInpbFUZulnwAS4DTn
Q1hwEY1ZU+nIG8q6cwAAABBzcXVpcnJlbC1yZWxlYXNlAAAAAAAAAAZzaGE1MTIAAABjAA
AAE2VjZHNhLXNoYTItbmlzdHAyNTYAAABIAAAAIAm7Ev7z+hDHI0QRaK1Xej0auLpBF21T
1M2dH131vIpZAAAAIGCMerbqjFrNkNpiA4jS5/nGa+EsZb+jyGeezv6M/I/M
-----END SSH SIGNATURE-----
";

    fn keys(lines: &[&str]) -> Vec<Key> {
        parse_keys(&lines.join("\n")).unwrap()
    }

    #[test]
    fn test_embedded_keys_are_readable() {
        // a wrong line in src/release_key.pub would make every later `sq update` refuse
        assert_eq!(embedded().err(), None);
    }

    #[test]
    fn test_parse_keys() {
        assert_eq!(parse_keys(""), Ok(vec![]));
        assert_eq!(parse_keys("# no key yet\n\n"), Ok(vec![]));
        let two = parse_keys(&format!("# old\n{}\n\n# new\n  {}  \n", ONE, TWO)).unwrap();
        assert_eq!(two.len(), 2);
        // as `ssh-keygen -l` prints them
        assert_eq!(two[0].fingerprint(), "SHA256:+vyluWDW9Hh9CnOzXIBYylVEfv8XgmOE8E2MggIenXI");
        assert_eq!(two[1].fingerprint(), "SHA256:aR6gYE3aZD2KYgcMS92GVQ0HL6XS+L1XAxnBvqPKKuw");
        // no comment after the key is fine
        assert_eq!(parse_keys(ONE.rsplit_once(' ').unwrap().0).unwrap(), vec![two[0].clone()]);
    }

    #[test]
    fn test_parse_keys_refuses_other_lines() {
        let bad = |line: &str| assert_eq!(parse_keys(&format!("{}\n{}\n", ONE, line)), Err(2), "{}", line);
        bad("hello");
        bad("ssh-ed25519");
        bad("ssh-ed25519 AAAA");
        bad("ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIFxczBojc5OedjNSR5MzNSpuMOqg0RdilB9RRBZdtlXH");
        bad(&format!("namespaces=\"file\" {}", ONE));
        bad(&ONE.replace("tlXH", "tl")); // cut off
        let encode = |parts: &[&[u8]]| {
            let mut out = Vec::new();
            parts.iter().for_each(|p| put_string(&mut out, p));
            format!("ssh-ed25519 {}", STANDARD.encode(out))
        };
        bad(&encode(&[b"ssh-rsa", &[7; 32]]));
        bad(&encode(&[KEY_TYPE, &[7; 31]]));
        // 32 bytes that anybody can "sign" for (the neutral element), and too much data
        let mut neutral = [0u8; 32];
        neutral[0] = 1;
        bad(&encode(&[KEY_TYPE, &neutral]));
        bad(&encode(&[KEY_TYPE, &Signer::new(1).key().0, b"more"]));
        assert_eq!(parse_keys(&encode(&[KEY_TYPE, &Signer::new(1).key().0])), Ok(vec![Signer::new(1).key()]));
    }

    #[test]
    fn test_verify_signatures_made_by_ssh_keygen() {
        let one = keys(&[ONE]);
        let file = FILE.as_bytes();
        assert_eq!(verify(&one, file, BY_ONE), Ok(&one[0]));
        assert_eq!(verify(&one, file, BY_ONE_SHA256), Ok(&one[0]));

        // changed file
        let changed = verify(&one, FILE.replace("3.0.0", "3.0.1").as_bytes(), BY_ONE).unwrap_err();
        assert!(changed.contains("was changed after signing"), "{}", changed);
        // changed signature
        let changed = verify(&one, file, &BY_ONE.replace("CHfAI", "CHfAJ")).unwrap_err();
        assert!(changed.contains("was changed after signing") || changed.contains("damaged"), "{}", changed);
        // the right file, but signed with another key
        let other = verify(&one, file, BY_TWO).unwrap_err();
        assert!(other.contains("a key this sq does not know (SHA256:aR6gYE3aZD2KYgcMS92GVQ0HL6XS+L1XAxnBvqPKKuw)"), "{}", other);
        // the right key, used for something else
        let other = verify(&one, file, BY_ONE_OTHER_NAMESPACE).unwrap_err();
        assert!(other.contains("was made for \"file\""), "{}", other);
        assert!(verify(&one, file, BY_ECDSA).unwrap_err().contains("not made with an ed25519 key"));
        // no key at all never counts as signed
        assert!(verify(&[], file, BY_ONE).is_err());
    }

    #[test]
    fn test_verify_while_a_key_is_replaced() {
        let file = FILE.as_bytes();
        let both = keys(&[ONE, TWO]);
        assert_eq!(verify(&both, file, BY_ONE), Ok(&both[0]));
        assert_eq!(verify(&both, file, BY_TWO), Ok(&both[1]));
        // signed with both keys: an sq that knows only one of them accepts it, in any order
        for signatures in [format!("{}{}", BY_ONE, BY_TWO), format!("{}{}", BY_TWO, BY_ONE)] {
            assert!(verify(&keys(&[ONE]), file, &signatures).is_ok());
            assert!(verify(&keys(&[TWO]), file, &signatures).is_ok());
            assert!(verify(&[Signer::new(1).key()], file, &signatures).is_err());
        }
        // a signature that doesn't count is no obstacle for one that does, and every reason is named once
        assert!(verify(&keys(&[ONE]), file, &format!("{}{}", BY_ONE_OTHER_NAMESPACE, BY_ONE)).is_ok());
        let why = verify(&keys(&[ONE]), file, &format!("{}{}{}", BY_ONE_OTHER_NAMESPACE, BY_TWO, BY_TWO)).unwrap_err();
        assert_eq!(why.matches("; ").count(), 1, "{}", why);
    }

    #[test]
    fn test_verify_refuses_every_changed_byte() {
        let signer = Signer::new(1);
        let (keys, file) = ([signer.key()], FILE.as_bytes());
        let raw = signer.sign_raw(file);
        assert!(verify(&keys, file, &armor(&raw)).is_ok());
        for i in 0..raw.len() {
            let mut changed = raw.clone();
            changed[i] ^= 0x01;
            assert!(verify(&keys, file, &armor(&changed)).is_err(), "byte {} of {}", i, raw.len());
        }
        for len in 0..raw.len() {
            assert!(verify(&keys, file, &armor(&raw[..len])).is_err(), "cut off after {}", len);
        }
        let longer: Vec<u8> = raw.iter().copied().chain([0]).collect();
        assert!(verify(&keys, file, &armor(&longer)).is_err());
    }

    #[test]
    fn test_verify_refuses_what_it_cannot_read() {
        let file = FILE.as_bytes();
        let why = |signer: &Signer| verify(&[signer.key()], file, &signer.sign(file)).unwrap_err();
        assert!(why(&Signer { version: 2, ..Signer::new(1) }).contains("version 2 of the signature format"));
        assert!(why(&Signer { hash_name: "md5", ..Signer::new(1) }).contains("damaged"));
        // the text of the file never reaches the terminal as it is
        assert!(why(&Signer { namespace: "x\x1b[2J", ..Signer::new(1) }).contains("\\u{1b}[2J"));
        // "reserved" is ignored, but it is part of what is signed
        let reserved = Signer { reserved: "later", ..Signer::new(1) };
        assert!(verify(&[reserved.key()], file, &reserved.sign(file)).is_ok());

        let keys = keys(&[ONE]);
        assert!(verify(&keys, file, "").unwrap_err().contains("no signature"));
        assert!(verify(&keys, file, "<html>not found</html>").unwrap_err().contains("no signature"));
        assert!(verify(&keys, file, BEGIN).unwrap_err().contains("damaged"));
        assert!(verify(&keys, file, &armor(b"SSHSIG")).unwrap_err().contains("damaged"));
        assert!(verify(&keys, file, &BY_ONE.replace("U1NI", "U*NI")).unwrap_err().contains("damaged"));
    }

    /// The ssh-keygen of this machine, which may be another version than the one that made the signatures above.
    #[test]
    fn test_verify_signature_of_the_installed_ssh_keygen() {
        let dir = crate::temp::TempDir::new().unwrap();
        let Some(key) = ssh_keygen_key(dir.path(), "key") else { return };
        let keys = [key];
        std::fs::write(dir.path().join("SHA256SUMS"), FILE).unwrap();
        assert!(ssh_keygen(dir.path(), &["-Y", "sign", "-n", NAMESPACE, "-f", "key", "SHA256SUMS"]).unwrap().status.success());
        let signature = std::fs::read_to_string(dir.path().join("SHA256SUMS.sig")).unwrap();
        assert_eq!(verify(&keys, FILE.as_bytes(), &signature), Ok(&keys[0]));
        assert!(verify(&keys, b"another file", &signature).is_err());
        let shown = ssh_keygen(dir.path(), &["-l", "-f", "key.pub"]).unwrap();
        assert!(String::from_utf8_lossy(&shown.stdout).contains(&keys[0].fingerprint()));
    }
}
