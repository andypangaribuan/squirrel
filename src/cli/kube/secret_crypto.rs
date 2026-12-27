/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (andypangaribuan@treasury.id)
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use crate::color;
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::Sha256;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{Ordering, compiler_fence};

pub const ENCRYPTED_HEADER_PREFIX: &str = "# SQUIRREL:ENCRYPTED:v1:";
/// The part of the header that is enough to recognize it, whatever happened to the rest of the line.
const HEADER_START: &str = "# SQUIRREL:ENC";
const NONCE_LEN: usize = 12;
const MIN_GCM_CIPHERTEXT_LEN: usize = 16;
const MAX_DECRYPT_ATTEMPTS: usize = 5;

/// PBKDF2 rounds of a new file.
const PBKDF2_ROUNDS: u32 = 600_000;
/// Rounds of a file that does not state them: every file written by sq 2.1.35 or older.
const UNSTATED_PBKDF2_ROUNDS: u32 = 100_000;
/// Reading stops here, so that a made-up count in a file cannot keep sq busy for minutes.
const MAX_PBKDF2_ROUNDS: u32 = 10_000_000;

/// The salt field of an old file: the salt and nothing else.
const SALT_LEN: usize = 16;
/// The salt field of a new file: the salt, `ROUNDS_TAG`, the rounds (4 bytes, big endian).
const SALT_WITH_ROUNDS_LEN: usize = SALT_LEN + 1 + 4;
const ROUNDS_TAG: u8 = 1;

const MIN_PASSWORD_CHARS: usize = 8;
const GOOD_PASSWORD_CHARS: usize = 12;

pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: volatile write to a valid mutable reference prevents the compiler from eliding the wipe.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

pub fn zeroize_string(s: &mut String) {
    // SAFETY: writing 0x00 bytes produces valid UTF-8, and the String is cleared immediately after.
    unsafe { zeroize_bytes(s.as_bytes_mut()) };
    s.clear();
}

pub fn write_tty(msg: &str) {
    if let Ok(mut tty) = OpenOptions::new().write(true).open("/dev/tty") {
        let _ = tty.write_all(msg.as_bytes());
        let _ = tty.flush();
    } else {
        let mut err = std::io::stderr();
        let _ = err.write_all(msg.as_bytes());
        let _ = err.flush();
    }
}

pub fn atomic_write_file(path: &Path, content: &[u8], unix_mode: Option<u32>) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!("Refusing to overwrite symlink '{}'", path.display()));
    }

    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let pid = std::process::id();

    for _ in 0..16 {
        let mut rnd = [0u8; 6];
        OsRng.fill_bytes(&mut rnd);
        let hex: String = rnd.iter().map(|b| format!("{:02x}", b)).collect();
        let tmp_path = parent.join(format!(".{}.sqtmp.{}.{}", file_name, pid, hex));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(unix_mode.unwrap_or(0o600));
        }

        match opts.open(&tmp_path) {
            Ok(mut file) => {
                if let Err(e) = file.write_all(content).and_then(|_| file.sync_all()) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!("Failed to write temporary file '{}': {}", tmp_path.display(), e));
                }
                #[cfg(unix)]
                if let Some(mode) = unix_mode {
                    use std::os::unix::fs::PermissionsExt;
                    if let Err(e) = file.set_permissions(fs::Permissions::from_mode(mode)) {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(format!("Failed to set permissions on '{}': {}", tmp_path.display(), e));
                    }
                }
                drop(file);

                if let Err(e) = fs::rename(&tmp_path, path) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!("Failed to replace '{}': {}", path.display(), e));
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("Failed to create temporary file in '{}': {}", parent.display(), e)),
        }
    }

    Err(format!("Failed to allocate unique temporary file for '{}'", path.display()))
}

pub type ParsedEnvelope = (Vec<u8>, [u8; NONCE_LEN], Vec<u8>);

pub fn validate_encrypted_envelope(encrypted_content: &str) -> Result<ParsedEnvelope, String> {
    let mut non_empty = encrypted_content.lines().map(str::trim).filter(|l| !l.is_empty());
    let first_line = non_empty.next().ok_or_else(|| "empty content".to_string())?;
    if non_empty.next().is_some() {
        return Err("encrypted content contains unexpected extra lines".to_string());
    }

    let Some(payload) = first_line.strip_prefix(ENCRYPTED_HEADER_PREFIX) else {
        return Err("content is not encrypted with SQUIRREL header".to_string());
    };

    let parts: Vec<&str> = payload.split(':').collect();
    if parts.len() != 3 {
        return Err("invalid encrypted payload format".to_string());
    }

    let salt = BASE64.decode(parts[0]).map_err(|_| "invalid salt base64".to_string())?;
    let nonce_vec = BASE64.decode(parts[1]).map_err(|_| "invalid nonce base64".to_string())?;
    let ciphertext = BASE64.decode(parts[2]).map_err(|_| "invalid ciphertext base64".to_string())?;

    pbkdf2_rounds(&salt)?;
    if nonce_vec.len() != NONCE_LEN {
        return Err("invalid nonce length".to_string());
    }
    if ciphertext.len() < MIN_GCM_CIPHERTEXT_LEN {
        return Err("invalid ciphertext length".to_string());
    }

    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&nonce_vec);
    Ok((salt, nonce, ciphertext))
}

pub fn is_encrypted(content: &str) -> bool {
    validate_encrypted_envelope(content).is_ok()
}

/// True when a line starts like an encrypted header, whether the rest is valid or not.
pub fn has_encrypted_header(content: &str) -> bool {
    content.lines().any(|l| l.trim_start_matches('\u{feff}').trim_start().starts_with(HEADER_START))
}

/// The plain text of a file that may be encrypted; asks for the password when it is.
///
/// An encrypted header that does not check out (cut off, edited, a merge conflict) is an error and never plain text: YAML
/// reads that line as a comment, so the manifest would still be valid and the Secret would be applied without any value.
pub fn open_text(content: &str, file_name: &str) -> Result<String, String> {
    if is_encrypted(content) {
        let text = prompt_and_decrypt(content, file_name);
        if has_encrypted_header(&text) {
            return Err(format!("'{}' was encrypted twice: decrypt it with 'secret -x' until it is plain text", file_name));
        }
        return Ok(text);
    }
    if has_encrypted_header(content) {
        let reason = validate_encrypted_envelope(content).err().unwrap_or_default();
        return Err(format!("'{}' has an encrypted header but is damaged ({}): restore it, for example from git", file_name, reason));
    }
    Ok(content.to_string())
}

pub fn read_password(prompt_msg: &str) -> Result<String, String> {
    let pwd = rpassword::prompt_password(prompt_msg).map_err(|e| format!("Failed to read password: {}", e))?;
    write_tty("\x1b[1A\x1b[2K\r");
    Ok(pwd)
}

/// Rules for a password that is about to encrypt something. Decrypting never applies them: an old file with a short password
/// must stay readable. `Ok(Some(..))` is a warning.
fn check_new_password(password: &str) -> Result<Option<String>, String> {
    let chars = password.chars().count();
    let why = "whoever has the encrypted file can try passwords without any limit";
    if chars == 0 {
        return Err("password cannot be empty".to_string());
    }
    if chars < MIN_PASSWORD_CHARS {
        return Err(format!("the password is too short ({} characters, at least {} needed): {}", chars, MIN_PASSWORD_CHARS, why));
    }
    if chars < GOOD_PASSWORD_CHARS {
        return Ok(Some(format!("warning: the password is short ({} characters, better {} or more): {}", chars, GOOD_PASSWORD_CHARS, why)));
    }
    Ok(None)
}

/// Asks twice for a password that will encrypt something.
pub fn read_password_confirmed(prompt_msg: &str, confirm_msg: &str) -> Result<String, String> {
    let mut pwd = read_password(prompt_msg)?;
    match check_new_password(&pwd) {
        Ok(None) => {}
        Ok(Some(warning)) => write_tty(&format!("{}\n", color::yellow(&warning))),
        Err(e) => {
            zeroize_string(&mut pwd);
            return Err(e);
        }
    }
    let mut confirm = read_password(confirm_msg)?;
    let matched = pwd == confirm;
    zeroize_string(&mut confirm);
    if !matched {
        zeroize_string(&mut pwd);
        return Err("passwords do not match".to_string());
    }
    Ok(pwd)
}

/// The salt field of a new file; the whole field is the PBKDF2 salt.
///
/// The round count sits inside the salt because an sq that does not know about it has to fail. It sees a valid header, takes
/// the field as an ordinary salt, derives a key with its own 100,000 rounds, and AES-GCM refuses that key. With the count in
/// a field of its own, the same sq would not recognize the header, take the line for a YAML comment and apply an empty Secret.
fn new_salt_field(rounds: u32) -> [u8; SALT_WITH_ROUNDS_LEN] {
    let mut field = [0u8; SALT_WITH_ROUNDS_LEN];
    OsRng.fill_bytes(&mut field[..SALT_LEN]);
    field[SALT_LEN] = ROUNDS_TAG;
    field[SALT_LEN + 1..].copy_from_slice(&rounds.to_be_bytes());
    field
}

/// The rounds a salt field asks for. Refuses everything sq does not write itself, before any password is asked.
fn pbkdf2_rounds(salt_field: &[u8]) -> Result<u32, String> {
    if salt_field.len() == SALT_LEN {
        return Ok(UNSTATED_PBKDF2_ROUNDS);
    }
    if salt_field.len() < SALT_LEN {
        return Err("invalid salt length".to_string());
    }
    if salt_field.len() != SALT_WITH_ROUNDS_LEN || salt_field[SALT_LEN] != ROUNDS_TAG {
        return Err("unknown salt format; if a newer sq wrote it, run 'sq update'".to_string());
    }
    let mut count = [0u8; 4];
    count.copy_from_slice(&salt_field[SALT_LEN + 1..]);
    let rounds = u32::from_be_bytes(count);
    if !(UNSTATED_PBKDF2_ROUNDS..=MAX_PBKDF2_ROUNDS).contains(&rounds) {
        return Err(format!("{} PBKDF2 rounds, only {} to {} are accepted", rounds, UNSTATED_PBKDF2_ROUNDS, MAX_PBKDF2_ROUNDS));
    }
    Ok(rounds)
}

fn derive_key(password: &str, salt: &[u8], rounds: u32) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, rounds, &mut key);
    key
}

pub fn encrypt_text(text: &str, password: &str) -> Result<String, String> {
    encrypt_with_rounds(text, password, PBKDF2_ROUNDS)
}

fn encrypt_with_rounds(text: &str, password: &str, rounds: u32) -> Result<String, String> {
    // A second layer around a damaged file, or one of a newer sq, would pass every later check and decrypt to a comment.
    if has_encrypted_header(text) {
        return Err("it already has an encrypted header: it is damaged, or a newer sq wrote it".to_string());
    }

    let salt = new_salt_field(rounds);
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);

    let mut key = derive_key(password, &salt, rounds);
    let cipher_res = Aes256Gcm::new_from_slice(&key);
    zeroize_bytes(&mut key);
    let cipher = cipher_res.map_err(|e| format!("Cipher init error: {}", e))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher.encrypt(nonce, text.as_bytes()).map_err(|_| "Encryption failed".to_string())?;

    let salt_b64 = BASE64.encode(salt);
    let nonce_b64 = BASE64.encode(nonce_bytes);
    let cipher_b64 = BASE64.encode(ciphertext);

    Ok(format!("{}{}:{}:{}\n", ENCRYPTED_HEADER_PREFIX, salt_b64, nonce_b64, cipher_b64))
}

pub fn decrypt_text(encrypted_content: &str, password: &str) -> Result<String, String> {
    let (salt, nonce_bytes, ciphertext) = validate_encrypted_envelope(encrypted_content)?;

    let mut key = derive_key(password, &salt, pbkdf2_rounds(&salt)?);
    let cipher_res = Aes256Gcm::new_from_slice(&key);
    zeroize_bytes(&mut key);
    let cipher = cipher_res.map_err(|e| format!("cipher init error: {}", e))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let decrypted_bytes =
        cipher.decrypt(nonce, ciphertext.as_ref()).map_err(|_| "decryption failed (incorrect password or corrupted data)".to_string())?;

    String::from_utf8(decrypted_bytes).map_err(|_| "decrypted data is not valid UTF-8".to_string())
}

pub fn prompt_and_decrypt(encrypted_content: &str, file_name: &str) -> String {
    if let Err(e) = validate_encrypted_envelope(encrypted_content) {
        write_tty(&format!("error decrypting {}: {}\n", file_name, e));
        std::process::exit(1);
    }

    let prompt_msg = format!("password to decrypt {}: ", file_name);
    for attempt in 0..MAX_DECRYPT_ATTEMPTS {
        let mut password = match read_password(&prompt_msg) {
            Ok(pwd) => pwd,
            Err(e) => {
                write_tty(&format!("error: {}\n", e));
                std::process::exit(1);
            }
        };

        if password.is_empty() {
            write_tty("cancelled\n");
            std::process::exit(1);
        }

        let res = decrypt_text(encrypted_content, &password);
        zeroize_string(&mut password);

        match res {
            Ok(decrypted) => return decrypted,
            Err(e) => {
                if attempt + 1 < MAX_DECRYPT_ATTEMPTS {
                    write_tty(&format!("error decrypting {}: {} ({}/{} attempts)", file_name, e, attempt + 1, MAX_DECRYPT_ATTEMPTS));
                    std::thread::sleep(std::time::Duration::from_secs(2));
                    write_tty("\r\x1b[2K");
                } else {
                    write_tty(&format!("error decrypting {}: {} (max attempts reached)\n", file_name, e));
                    std::process::exit(1);
                }
            }
        }
    }

    std::process::exit(1);
}

pub fn toggle_encrypt_decrypt_file(file_path: &str) -> Result<String, String> {
    let path = Path::new(file_path);
    let meta = fs::symlink_metadata(path).map_err(|_| format!("File '{}' not found", file_path))?;
    if meta.file_type().is_symlink() {
        return Err(format!("Refusing to operate on symlink '{}'", file_path));
    }

    let mut content = fs::read_to_string(path).map_err(|e| format!("failed to read file: {}", e))?;

    // A file that carries the SQUIRREL header but fails validation is a corrupted/tampered encrypted file,
    // not plaintext: report it instead of wrapping the broken ciphertext in a second encryption layer.
    if has_encrypted_header(&content)
        && let Err(e) = validate_encrypted_envelope(&content)
    {
        return Err(format!("'{}' has an encrypted header but is corrupted ({}); refusing to re-encrypt it", file_path, e));
    }

    if is_encrypted(&content) {
        let file_name = path.file_name().map_or(".secret.yml", |n| n.to_str().unwrap_or(".secret.yml"));
        let mut decrypted = prompt_and_decrypt(&content, file_name);
        let write_res = atomic_write_file(path, decrypted.as_bytes(), Some(0o600));
        zeroize_string(&mut decrypted);
        write_res.map_err(|e| format!("failed to write file: {}", e))?;
        Ok(format!("successfully decrypted: {}", file_path))
    } else {
        let mut password = match read_password_confirmed("password to encrypt: ", "confirm password: ") {
            Ok(p) => p,
            Err(e) => {
                zeroize_string(&mut content);
                return Err(e);
            }
        };
        let enc_res = encrypt_text(&content, &password);
        zeroize_string(&mut password);
        zeroize_string(&mut content);
        let encrypted = enc_res?;
        atomic_write_file(path, encrypted.as_bytes(), Some(0o644)).map_err(|e| format!("failed to write file: {}", e))?;
        Ok(format!("successfully encrypted: {}", file_path))
    }
}

/// How sq 2.1.35 and older read an encrypted file: copied from that version, unchanged. The tests use it to see what such an
/// sq, still installed on another machine, does with a file written by this one.
#[cfg(test)]
mod old_sq {
    use aes_gcm::{
        Aes256Gcm, Nonce,
        aead::{Aead, KeyInit},
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use pbkdf2::pbkdf2_hmac;
    use sha2::Sha256;

    const ENCRYPTED_HEADER_PREFIX: &str = "# SQUIRREL:ENCRYPTED:v1:";
    const MIN_SALT_LEN: usize = 16;
    const NONCE_LEN: usize = 12;
    const MIN_GCM_CIPHERTEXT_LEN: usize = 16;

    type ParsedEnvelope = (Vec<u8>, [u8; NONCE_LEN], Vec<u8>);

    fn validate_encrypted_envelope(encrypted_content: &str) -> Result<ParsedEnvelope, String> {
        let mut non_empty = encrypted_content.lines().map(str::trim).filter(|l| !l.is_empty());
        let first_line = non_empty.next().ok_or_else(|| "empty content".to_string())?;
        if non_empty.next().is_some() {
            return Err("encrypted content contains unexpected extra lines".to_string());
        }

        let Some(payload) = first_line.strip_prefix(ENCRYPTED_HEADER_PREFIX) else {
            return Err("content is not encrypted with SQUIRREL header".to_string());
        };

        let parts: Vec<&str> = payload.split(':').collect();
        if parts.len() != 3 {
            return Err("invalid encrypted payload format".to_string());
        }

        let salt = BASE64.decode(parts[0]).map_err(|_| "invalid salt base64".to_string())?;
        let nonce_vec = BASE64.decode(parts[1]).map_err(|_| "invalid nonce base64".to_string())?;
        let ciphertext = BASE64.decode(parts[2]).map_err(|_| "invalid ciphertext base64".to_string())?;

        if salt.len() < MIN_SALT_LEN {
            return Err("invalid salt length".to_string());
        }
        if nonce_vec.len() != NONCE_LEN {
            return Err("invalid nonce length".to_string());
        }
        if ciphertext.len() < MIN_GCM_CIPHERTEXT_LEN {
            return Err("invalid ciphertext length".to_string());
        }

        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&nonce_vec);
        Ok((salt, nonce, ciphertext))
    }

    pub fn is_encrypted(content: &str) -> bool {
        validate_encrypted_envelope(content).is_ok()
    }

    fn derive_key(password: &str, salt: &[u8]) -> [u8; 32] {
        let mut key = [0u8; 32];
        pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, 100_000, &mut key);
        key
    }

    pub fn decrypt_text(encrypted_content: &str, password: &str) -> Result<String, String> {
        let (salt, nonce_bytes, ciphertext) = validate_encrypted_envelope(encrypted_content)?;
        let key = derive_key(password, &salt);
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("cipher init error: {}", e))?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let decrypted_bytes = cipher
            .decrypt(nonce, ciphertext.as_ref())
            .map_err(|_| "decryption failed (incorrect password or corrupted data)".to_string())?;
        String::from_utf8(decrypted_bytes).map_err(|_| "decrypted data is not valid UTF-8".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Written by the real sq 2.1.35 (`secret -x`), with a made-up content and password.
    const FILE_OF_SQ_2_1_35: &str = "# SQUIRREL:ENCRYPTED:v1:Wp3RYILFmZ3zDI2YFO1B1Q==:nk2vZUgvJoVEybiH:B5yL2g6/HJLJyVIgAWgogNERMImt6YhQty4ifkwCoC/AHAHRBQeBlj/wVOZq0UmRJpNs2If+tFc=\n";
    const ITS_PASSWORD: &str = "old-sq-password";
    const ITS_CONTENT: &str = "DB_PASS: made-up-value\nAPI_KEY: \"k-123\"\n";

    fn rounds_of(encrypted: &str) -> Result<u32, String> {
        let payload = encrypted.trim().strip_prefix(ENCRYPTED_HEADER_PREFIX).unwrap();
        pbkdf2_rounds(&BASE64.decode(payload.split(':').next().unwrap()).unwrap())
    }

    /// A well-formed file whose salt field is `salt`.
    fn file_with_salt(salt: &[u8]) -> String {
        format!("{}{}:{}:{}\n", ENCRYPTED_HEADER_PREFIX, BASE64.encode(salt), BASE64.encode([2u8; 12]), BASE64.encode([3u8; 32]))
    }

    /// The same content and password as written by this version. Made once: 600,000 rounds take seconds in a debug build.
    fn new_file() -> &'static str {
        static FILE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        FILE.get_or_init(|| encrypt_text(ITS_CONTENT, ITS_PASSWORD).unwrap())
    }

    /// Like `encrypt_text`, for the tests where the rounds do not matter.
    fn encrypt_fast(text: &str, password: &str) -> String {
        encrypt_with_rounds(text, password, UNSTATED_PBKDF2_ROUNDS).unwrap()
    }

    fn salt_asking_for(rounds: u32) -> Vec<u8> {
        let mut salt = vec![7u8; SALT_LEN];
        salt.push(ROUNDS_TAG);
        salt.extend_from_slice(&rounds.to_be_bytes());
        salt
    }

    #[test]
    fn test_encrypt_decrypt_cycle() {
        assert!(is_encrypted(new_file()));
        assert!(new_file().starts_with("# SQUIRREL:ENCRYPTED:v1:"));
        assert_eq!(rounds_of(new_file()), Ok(600_000));
        assert_eq!(decrypt_text(new_file(), ITS_PASSWORD).as_deref(), Ok(ITS_CONTENT));
    }

    #[test]
    fn test_old_files_stay_readable() {
        assert!(is_encrypted(FILE_OF_SQ_2_1_35));
        assert_eq!(rounds_of(FILE_OF_SQ_2_1_35), Ok(100_000));
        assert_eq!(decrypt_text(FILE_OF_SQ_2_1_35, ITS_PASSWORD).as_deref(), Ok(ITS_CONTENT));
    }

    #[test]
    fn test_older_sq_fails_on_a_new_file_instead_of_reading_it_as_plain_text() {
        assert_eq!(old_sq::decrypt_text(FILE_OF_SQ_2_1_35, ITS_PASSWORD).as_deref(), Ok(ITS_CONTENT), "the copy acts like the original");

        assert!(old_sq::is_encrypted(new_file()), "not recognized as encrypted = applied as a YAML comment = an empty Secret");
        let answer = old_sq::decrypt_text(new_file(), ITS_PASSWORD);
        assert_eq!(answer, Err("decryption failed (incorrect password or corrupted data)".to_string()));

        // The obvious alternative, a field of its own for the rounds, is exactly that trap
        let with_a_field = new_file().replace("ENCRYPTED:v1:", "ENCRYPTED:v1:600000:");
        assert!(!old_sq::is_encrypted(&with_a_field));
    }

    #[test]
    fn test_rounds_in_a_file_are_bounded() {
        let start = std::time::Instant::now();
        for rounds in [0, 1, 99_999, 10_000_001, u32::MAX] {
            let file = file_with_salt(&salt_asking_for(rounds));
            let error = decrypt_text(&file, "any password").unwrap_err();
            assert!(error.contains(&format!("{} PBKDF2 rounds", rounds)), "{}", error);
            assert!(!is_encrypted(&file));
        }
        assert!(start.elapsed().as_secs() < 5, "a refused count must not be computed first");
        for rounds in [100_000, 600_000, 10_000_000] {
            assert!(is_encrypted(&file_with_salt(&salt_asking_for(rounds))));
        }

        // A longer salt, or another tag, is something this version cannot know: say so before asking for a password
        for salt in [vec![7u8; 17], vec![7u8; 21], vec![7u8; 32]] {
            let error = validate_encrypted_envelope(&file_with_salt(&salt)).unwrap_err();
            assert!(error.contains("sq update"), "{}", error);
        }
    }

    #[test]
    fn test_changing_the_rounds_in_the_header_breaks_the_file() {
        let file = encrypt_with_rounds("DB_PASS: x\n", "correct-password", 100_001).unwrap();
        let payload = file.trim().strip_prefix(ENCRYPTED_HEADER_PREFIX).unwrap();
        let (salt, rest) = payload.split_once(':').unwrap();
        let mut salt = BASE64.decode(salt).unwrap();
        *salt.last_mut().unwrap() -= 1;
        let weakened = format!("{}{}:{}\n", ENCRYPTED_HEADER_PREFIX, BASE64.encode(salt), rest);
        assert_eq!(rounds_of(&weakened), Ok(100_000));
        assert!(decrypt_text(&weakened, "correct-password").is_err());
    }

    #[test]
    fn test_new_password_rules() {
        assert!(check_new_password("").unwrap_err().contains("empty"));
        assert!(check_new_password("seven77").unwrap_err().contains("7 characters"));
        assert!(check_new_password("éééé").is_err(), "4 characters, 8 bytes");
        assert!(check_new_password("eight888").unwrap().unwrap().contains("8 characters"));
        assert!(check_new_password("eleven-char").unwrap().is_some());
        assert_eq!(check_new_password("twelve-chars"), Ok(None));

        // The rule is for new passwords: what a short one encrypted before is still readable
        let old = encrypt_fast("DB_PASS: x\n", "a");
        assert!(decrypt_text(&old, "a").is_ok());
    }

    #[test]
    fn test_damaged_files_are_never_taken_for_plain_text() {
        let line = FILE_OF_SQ_2_1_35.trim();
        let damaged = [
            line[..line.len() - 3].to_string(),
            line[..40].to_string(),
            "# SQUIRREL:ENCRYPTED:v1:".to_string(),
            "# SQUIRREL:ENC".to_string(),
            line.replace("ENCRYPTED:v1", "ENCRYPTED:v2"),
            format!("  {}\nEXTRA: x\n", line),
            format!("\u{feff}{}\nEXTRA: x\n", line),
            format!("<<<<<<< HEAD\n{0}\n=======\n{0}\n>>>>>>> other\n", line),
        ];
        for content in &damaged {
            let error = open_text(content, ".secret.yml").unwrap_err();
            assert!(error.contains("'.secret.yml' has an encrypted header but is damaged"), "{:?}: {}", content, error);
            assert!(
                encrypt_with_rounds(content, "correct-password", 100_000).is_err(),
                "must not be encrypted a second time: {:?}",
                content
            );
        }
        assert_eq!(
            open_text("DB_PASS: x # not SQUIRREL:ENCRYPTED\n", ".secret.yml").as_deref(),
            Ok("DB_PASS: x # not SQUIRREL:ENCRYPTED\n")
        );
    }

    #[test]
    fn test_wrong_password_fails() {
        let plain = "hello world";
        let encrypted = encrypt_fast(plain, "correct_pass");
        let result = decrypt_text(&encrypted, "wrong_pass");
        assert!(result.is_err());
    }

    #[test]
    fn test_is_encrypted_rejects_spoofed_header_and_trailing_plaintext() {
        assert!(!is_encrypted("# SQUIRREL:ENCRYPTED:v1:\nDB_PASS: hunter2\n"));
        assert!(!is_encrypted("# SQUIRREL:ENCRYPTED:v1:abc:def:ghi\n"));

        let valid = encrypt_fast("secret", "pw");
        let tampered = format!("{}EXTRA_PLAINTEXT_SECRET: leaked\n", valid);
        assert!(!is_encrypted(&tampered));
        assert!(decrypt_text(&tampered, "pw").is_err());
    }

    #[test]
    fn test_decrypt_rejects_short_salt() {
        let forged = file_with_salt(&[1u8; 4]);
        assert!(!is_encrypted(&forged));
        assert!(decrypt_text(&forged, "pw").is_err());
    }

    #[test]
    fn test_toggle_refuses_to_reencrypt_corrupted_file() {
        let dir = std::env::temp_dir().join(format!("sq_toggle_corrupt_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join(".secret.yml");

        // Valid envelope followed by an extra plaintext line: header present, validation fails
        let valid = encrypt_fast("DB_PASS: x\n", "pw");
        let corrupted = format!("{}EXTRA: line\n", valid);
        fs::write(&file, &corrupted).unwrap();

        let res = toggle_encrypt_decrypt_file(file.to_str().unwrap());
        assert!(res.is_err(), "corrupted encrypted file must be reported, not re-encrypted");
        assert!(res.unwrap_err().contains("corrupted"));
        assert_eq!(fs::read_to_string(&file).unwrap(), corrupted, "file must be left untouched");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_zeroize_helpers() {
        let mut b = [0xAAu8; 32];
        zeroize_bytes(&mut b);
        assert_eq!(b, [0u8; 32]);

        let mut s = "top_secret_token".to_string();
        zeroize_string(&mut s);
        assert!(s.is_empty());
    }
}
