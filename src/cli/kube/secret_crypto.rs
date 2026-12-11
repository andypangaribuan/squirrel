/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (andypangaribuan@treasury.id)
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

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
const MIN_SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const MIN_GCM_CIPHERTEXT_LEN: usize = 16;
const MAX_DECRYPT_ATTEMPTS: usize = 5;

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

pub fn read_password(prompt_msg: &str) -> Result<String, String> {
    let pwd = rpassword::prompt_password(prompt_msg).map_err(|e| format!("Failed to read password: {}", e))?;
    write_tty("\x1b[1A\x1b[2K\r");
    Ok(pwd)
}

pub fn read_password_confirmed(prompt_msg: &str, confirm_msg: &str) -> Result<String, String> {
    let mut pwd = read_password(prompt_msg)?;
    if pwd.is_empty() {
        return Err("password cannot be empty".to_string());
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

fn derive_key(password: &str, salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, 100_000, &mut key);
    key
}

pub fn encrypt_text(text: &str, password: &str) -> Result<String, String> {
    let mut salt = [0u8; MIN_SALT_LEN];
    OsRng.fill_bytes(&mut salt);

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);

    let mut key = derive_key(password, &salt);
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

    let mut key = derive_key(password, &salt);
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
    if content.trim_start().starts_with(ENCRYPTED_HEADER_PREFIX)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_cycle() {
        let plain = "stringData:\n  APP_NAME: partner-api\n  DB_PASS: mysecretpassword\n";
        let password = "my_strong_password_123";

        let encrypted = encrypt_text(plain, password).expect("Encryption failed");
        assert!(is_encrypted(&encrypted));

        let decrypted = decrypt_text(&encrypted, password).expect("Decryption failed");
        assert_eq!(plain, decrypted);
    }

    #[test]
    fn test_wrong_password_fails() {
        let plain = "hello world";
        let encrypted = encrypt_text(plain, "correct_pass").unwrap();
        let result = decrypt_text(&encrypted, "wrong_pass");
        assert!(result.is_err());
    }

    #[test]
    fn test_is_encrypted_rejects_spoofed_header_and_trailing_plaintext() {
        assert!(!is_encrypted("# SQUIRREL:ENCRYPTED:v1:\nDB_PASS: hunter2\n"));
        assert!(!is_encrypted("# SQUIRREL:ENCRYPTED:v1:abc:def:ghi\n"));

        let valid = encrypt_text("secret", "pw").unwrap();
        let tampered = format!("{}EXTRA_PLAINTEXT_SECRET: leaked\n", valid);
        assert!(!is_encrypted(&tampered));
        assert!(decrypt_text(&tampered, "pw").is_err());
    }

    #[test]
    fn test_decrypt_rejects_short_salt() {
        let short_salt = BASE64.encode([1u8; 4]);
        let nonce = BASE64.encode([2u8; 12]);
        let ct = BASE64.encode([3u8; 32]);
        let forged = format!("{}{}:{}:{}\n", ENCRYPTED_HEADER_PREFIX, short_salt, nonce, ct);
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
        let valid = encrypt_text("DB_PASS: x\n", "pw").unwrap();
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
