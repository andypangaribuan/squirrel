/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use crate::cli::kube::secret_crypto;
use crate::color;
use crate::util;
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::Sha256;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

const GZE_MAGIC: &[u8; 8] = b"SQGZE1\0\0";
const GZE_CHUNK_SIZE: usize = 64 * 1024;
const GZE_PBKDF2_ITERS: u32 = 100_000;
const GZE_MAX_CHUNK_CT_LEN: usize = GZE_CHUNK_SIZE + 1024;
const MAX_DECRYPT_ATTEMPTS: usize = 3;

#[derive(Debug)]
enum GzeError {
    AuthFailed,
    Corrupt(String),
    Io(String),
    Cancelled,
}

impl GzeError {
    fn message(&self) -> String {
        match self {
            GzeError::AuthFailed => "decryption failed (incorrect password or corrupted archive)".to_string(),
            GzeError::Corrupt(m) | GzeError::Io(m) => m.clone(),
            GzeError::Cancelled => "cancelled".to_string(),
        }
    }
}

pub fn run(args: &[String]) {
    if args.is_empty() {
        print_help();
        return;
    }

    match args[0].as_str() {
        "compose" => exec_docker_compose(&args[1..]),
        "images" => exec_docker_images(&args[1..]),
        "ps" => exec_docker_ps(&args[1..]),
        "--help" | "-h" | "help" => print_help(),
        unknown => {
            eprintln!("Unknown docker command: {}", unknown);
            print_help();
            std::process::exit(1);
        }
    }
}

fn print_help() {
    let commands = color::bold_green("commands:");
    util::print(format!(
        r#"
info : execute docker cli
usage: sq docker

{commands}
  ps        list container               opt: -c/--compact
  images    list/export/import image     opt: -c/--contains, -gze
  compose   execute docker compose cli   opt: ps, -c/--compact (uses -a)"#
    ));
}

fn run_docker_captured(args: &[String]) -> Result<String, i32> {
    let output = match Command::new("docker").args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).output() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error running docker: {}", e)));
            return Err(1);
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let msg = if !stderr.trim().is_empty() { stderr.trim() } else { stdout.trim() };
        if !msg.is_empty() {
            eprintln!("{}", color::bold_red(msg));
        }
        return Err(output.status.code().unwrap_or(1));
    }

    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

fn has_raw_passthrough_flag(args: &[String]) -> bool {
    args.iter().any(|a| {
        a == "-q"
            || a == "--quiet"
            || a == "--format"
            || a.starts_with("--format=")
            || a == "--services"
            || a == "--no-trunc"
            || a == "-h"
            || a == "--help"
    })
}

pub fn exec_docker_images(args: &[String]) {
    let mut contains_filter: Option<String> = None;
    let mut is_gze = false;
    let mut output_path: Option<String> = None;
    let mut target: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--contains" || arg == "-c" {
            if i + 1 >= args.len() {
                eprintln!("{}", color::bold_red(&format!("Error: {} requires a filter value", arg)));
                std::process::exit(1);
            }
            contains_filter = Some(args[i + 1].clone());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--contains=") {
            contains_filter = Some(val.to_string());
            i += 1;
        } else if let Some(val) = arg.strip_prefix("-c=") {
            contains_filter = Some(val.to_string());
            i += 1;
        } else if arg == "-gze" || arg == "--gze" {
            is_gze = true;
            i += 1;
        } else if arg == "-o" || arg == "--output" {
            if i + 1 >= args.len() {
                eprintln!("{}", color::bold_red(&format!("Error: {} requires a file path", arg)));
                std::process::exit(1);
            }
            output_path = Some(args[i + 1].clone());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--output=") {
            output_path = Some(val.to_string());
            i += 1;
        } else if let Some(val) = arg.strip_prefix("-o=") {
            output_path = Some(val.to_string());
            i += 1;
        } else if arg == "--help" || arg == "-h" {
            print_images_help();
            return;
        } else if arg.starts_with('-') {
            eprintln!("{}", color::bold_red(&format!("Unknown option for 'sq docker images': {}", arg)));
            print_images_help();
            std::process::exit(1);
        } else if target.is_none() {
            target = Some(arg.clone());
            i += 1;
        } else {
            eprintln!("{}", color::bold_red(&format!("Unexpected extra argument: {}", arg)));
            print_images_help();
            std::process::exit(1);
        }
    }

    if is_gze {
        let Some(target_val) = target else {
            eprintln!("{}", color::bold_red("Error: missing image name or .tar.gz.enc file path for -gze"));
            print_images_help();
            std::process::exit(1);
        };
        exec_docker_images_gze(&target_val, output_path.as_deref());
        return;
    }

    let output = match run_docker_captured(&["images".to_string()]) {
        Ok(o) => o,
        Err(code) => std::process::exit(code),
    };

    let (headers, mut loaded) = if output.to_uppercase().contains("DISK USAGE") {
        let hdrs = vec!["IMAGE", "DISK USAGE", "EXTRA"];
        let data = util::table_loader(&output, &hdrs);
        (hdrs, data)
    } else {
        let hdrs = vec!["REPOSITORY", "TAG", "SIZE", "EXTRA"];
        let data = util::table_loader(&output, &hdrs);
        let hdrs = vec!["IMAGE", "DISK USAGE", "EXTRA"];
        let data = data
            .into_iter()
            .map(|row| {
                let repo = row.get("REPOSITORY").cloned().unwrap_or_default();
                let tag = row.get("TAG").cloned().unwrap_or_default();
                let img = if tag.is_empty() || tag == "<none>" { repo } else { format!("{}:{}", repo, tag) };
                let disk = row.get("SIZE").cloned().unwrap_or_default();
                let extra = row.get("EXTRA").cloned().unwrap_or_default();
                let mut map = std::collections::HashMap::new();
                map.insert("IMAGE".to_string(), img);
                map.insert("DISK USAGE".to_string(), disk);
                map.insert("EXTRA".to_string(), extra);
                map
            })
            .collect();
        (hdrs, data)
    };

    if let Some(ref filter) = contains_filter {
        let filter_lower = filter.to_lowercase();
        loaded.retain(|row| row.get("IMAGE").map(|img| img.to_lowercase().contains(&filter_lower)).unwrap_or(false));
    }

    let items = util::table_to_items(&loaded, &headers);
    util::print(util::table_print(&headers, &items));
}

fn print_images_help() {
    let options = color::bold_green("options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : list docker images, or export/import password-encrypted .tar.gz.enc archives
usage: sq docker images [options]
       sq docker images <image> -gze [-o <file>]
       sq docker images <file.tar.gz.enc> -gze

{options}
  -c, --contains   [+value] filter listed images by name
  -gze, --gze      export image (gzip + AES-256-GCM) or decrypt & load .tar.gz.enc into docker
  -o, --output     [+value] custom output file path when exporting with -gze

{examples}
  sq docker images                            list all local docker images
  sq docker images -c postgres                filter images containing "postgres"
  sq docker images my-image:latest -gze       export & encrypt to my-image.tar.gz.enc
  sq docker images my-image.tar.gz.enc -gze   decrypt & load archive into local docker"#
    ));
}

fn is_gze_archive_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic).is_ok() && &magic == GZE_MAGIC
}

fn default_gze_output_filename(image: &str) -> String {
    let base = image.rsplit('/').next().unwrap_or(image);
    let trimmed = base.strip_suffix(":latest").unwrap_or(base);
    let sanitized: String =
        trimmed.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '-' }).collect();
    let clean = sanitized.trim_matches('-');
    let stem = if clean.is_empty() { "docker-image" } else { clean };
    format!("{}.tar.gz.enc", stem)
}

fn exec_docker_images_gze(target: &str, custom_output: Option<&str>) {
    let path = Path::new(target);
    // Explicit -o/--output always means export mode
    let looks_like_archive =
        custom_output.is_none() && (target.ends_with(".tar.gz.enc") || target.ends_with(".enc") || is_gze_archive_file(path));

    if looks_like_archive {
        if !path.is_file() {
            eprintln!("{}", color::bold_red(&format!("Error: encrypted archive '{}' not found", target)));
            std::process::exit(1);
        }
        import_encrypted_image(path);
    } else {
        let out_name = custom_output.map(|s| s.to_string()).unwrap_or_else(|| default_gze_output_filename(target));
        export_encrypted_image(target, Path::new(&out_name));
    }
}

fn gze_derive_key(password: &str, salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, GZE_PBKDF2_ITERS, &mut key);
    key
}

fn gze_chunk_nonce(prefix: &[u8; 8], chunk_idx: u32) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(prefix);
    nonce[8..12].copy_from_slice(&chunk_idx.to_be_bytes());
    nonce
}

fn gze_chunk_aad(chunk_idx: u32, flags: u8) -> [u8; 13] {
    let mut aad = [0u8; 13];
    aad[..8].copy_from_slice(GZE_MAGIC);
    aad[8..12].copy_from_slice(&chunk_idx.to_be_bytes());
    aad[12] = flags;
    aad
}

fn read_chunk_exact_or_eof<R: Read>(reader: &mut R, buf: &mut Vec<u8>, max_len: usize) -> io::Result<usize> {
    buf.resize(max_len, 0);
    let mut total = 0;
    while total < max_len {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                buf.truncate(total);
                return Err(e);
            }
        }
    }
    buf.truncate(total);
    Ok(total)
}

fn read_exact_retry<R: Read>(reader: &mut R, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        match reader.read(buf) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected eof")),
            Ok(n) => buf = &mut buf[n..],
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn check_eof_no_trailing<R: Read>(reader: &mut R) -> Result<(), GzeError> {
    let mut trailing = [0u8; 1];
    loop {
        match reader.read(&mut trailing) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err(GzeError::Corrupt("unexpected trailing data after final encrypted chunk".to_string())),
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(GzeError::Io(format!("Read error checking EOF: {}", e))),
        }
    }
}

fn encrypt_stream<R: Read, W: Write>(reader: &mut R, writer: &mut W, password: &str, cancel: Option<&AtomicBool>) -> Result<u64, GzeError> {
    let mut salt = [0u8; 16];
    let mut nonce_prefix = [0u8; 8];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_prefix);

    let mut key = gze_derive_key(password, &salt);
    let cipher_res = Aes256Gcm::new_from_slice(&key);
    secret_crypto::zeroize_bytes(&mut key);
    let cipher = cipher_res.map_err(|e| GzeError::Io(format!("Cipher init error: {}", e)))?;

    writer.write_all(GZE_MAGIC).map_err(|e| GzeError::Io(format!("Write error: {}", e)))?;
    writer.write_all(&salt).map_err(|e| GzeError::Io(format!("Write error: {}", e)))?;
    writer.write_all(&nonce_prefix).map_err(|e| GzeError::Io(format!("Write error: {}", e)))?;

    let mut written: u64 = 32;
    let mut curr = Vec::with_capacity(GZE_CHUNK_SIZE);
    let mut next = Vec::with_capacity(GZE_CHUNK_SIZE);
    read_chunk_exact_or_eof(reader, &mut curr, GZE_CHUNK_SIZE).map_err(|e| GzeError::Io(format!("Read error: {}", e)))?;

    let mut chunk_idx: u32 = 0;
    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(GzeError::Cancelled);
        }

        read_chunk_exact_or_eof(reader, &mut next, GZE_CHUNK_SIZE).map_err(|e| GzeError::Io(format!("Read error: {}", e)))?;
        let is_final = next.is_empty();
        let flags: u8 = if is_final { 1 } else { 0 };

        let nonce_bytes = gze_chunk_nonce(&nonce_prefix, chunk_idx);
        let aad = gze_chunk_aad(chunk_idx, flags);
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: &curr, aad: &aad })
            .map_err(|_| GzeError::Io("Encryption failed".to_string()))?;

        let ct_len = u32::try_from(ct.len()).map_err(|_| GzeError::Corrupt("Chunk overflow".to_string()))?;
        writer.write_all(&ct_len.to_be_bytes()).map_err(|e| GzeError::Io(format!("Write error: {}", e)))?;
        writer.write_all(&[flags]).map_err(|e| GzeError::Io(format!("Write error: {}", e)))?;
        writer.write_all(&ct).map_err(|e| GzeError::Io(format!("Write error: {}", e)))?;
        written += 5 + ct.len() as u64;

        if is_final {
            break;
        }
        std::mem::swap(&mut curr, &mut next);
        chunk_idx = chunk_idx.checked_add(1).ok_or_else(|| GzeError::Corrupt("Archive exceeds maximum supported size".to_string()))?;
    }

    writer.flush().map_err(|e| GzeError::Io(format!("Flush error: {}", e)))?;
    Ok(written)
}

struct GzeDecryptHeader {
    cipher: Aes256Gcm,
    nonce_prefix: [u8; 8],
    first_chunk: Vec<u8>,
    first_is_final: bool,
}

fn read_and_decrypt_chunk<R: Read>(
    reader: &mut R,
    cipher: &Aes256Gcm,
    nonce_prefix: &[u8; 8],
    chunk_idx: u32,
) -> Result<(Vec<u8>, bool), GzeError> {
    let mut meta = [0u8; 5];
    read_exact_retry(reader, &mut meta).map_err(|_| GzeError::Corrupt("unexpected end of encrypted file".to_string()))?;

    let ct_len = u32::from_be_bytes([meta[0], meta[1], meta[2], meta[3]]) as usize;
    let flags = meta[4];
    if !(16..=GZE_MAX_CHUNK_CT_LEN).contains(&ct_len) || (flags != 0 && flags != 1) {
        return Err(GzeError::Corrupt("corrupted encrypted archive header".to_string()));
    }

    let mut ct = vec![0u8; ct_len];
    read_exact_retry(reader, &mut ct).map_err(|_| GzeError::Corrupt("unexpected end of encrypted chunk".to_string()))?;

    let nonce_bytes = gze_chunk_nonce(nonce_prefix, chunk_idx);
    let aad = gze_chunk_aad(chunk_idx, flags);
    let plain = cipher.decrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: &ct, aad: &aad }).map_err(|_| GzeError::AuthFailed)?;

    Ok((plain, flags == 1))
}

fn open_and_verify_gze<R: Read>(reader: &mut R, password: &str) -> Result<GzeDecryptHeader, GzeError> {
    let mut hdr = [0u8; 32];
    read_exact_retry(reader, &mut hdr).map_err(|_| GzeError::Corrupt("file is too small to be a valid SQGZE archive".to_string()))?;
    if &hdr[0..8] != GZE_MAGIC {
        return Err(GzeError::Corrupt("file is not a valid sq -gze encrypted archive".to_string()));
    }

    let salt = &hdr[8..24];
    let mut nonce_prefix = [0u8; 8];
    nonce_prefix.copy_from_slice(&hdr[24..32]);

    let mut key = gze_derive_key(password, salt);
    let cipher_res = Aes256Gcm::new_from_slice(&key);
    secret_crypto::zeroize_bytes(&mut key);
    let cipher = cipher_res.map_err(|e| GzeError::Io(format!("Cipher init error: {}", e)))?;
    let (first_chunk, first_is_final) = read_and_decrypt_chunk(reader, &cipher, &nonce_prefix, 0)?;

    Ok(GzeDecryptHeader { cipher, nonce_prefix, first_chunk, first_is_final })
}

// Authenticates every remaining chunk and verifies clean EOF before releasing any plaintext to docker load
fn verify_remaining_chunks<R: Read>(reader: &mut R, init: &GzeDecryptHeader) -> Result<(), GzeError> {
    let mut is_final = init.first_is_final;
    let mut chunk_idx: u32 = 1;

    while !is_final {
        let (_plain, fin) = read_and_decrypt_chunk(reader, &init.cipher, &init.nonce_prefix, chunk_idx)?;
        is_final = fin;
        if !is_final {
            chunk_idx = chunk_idx.checked_add(1).ok_or_else(|| GzeError::Corrupt("Archive chunk index overflow".to_string()))?;
        }
    }

    check_eof_no_trailing(reader)
}

fn decrypt_stream_remainder<R: Read, W: Write>(reader: &mut R, writer: &mut W, init: GzeDecryptHeader) -> Result<u64, GzeError> {
    writer.write_all(&init.first_chunk).map_err(|e| GzeError::Io(format!("Write error: {}", e)))?;
    let mut total = init.first_chunk.len() as u64;
    let mut is_final = init.first_is_final;
    let mut chunk_idx: u32 = 1;

    while !is_final {
        let (plain, fin) = read_and_decrypt_chunk(reader, &init.cipher, &init.nonce_prefix, chunk_idx)?;
        writer.write_all(&plain).map_err(|e| GzeError::Io(format!("Write error: {}", e)))?;
        total += plain.len() as u64;
        is_final = fin;
        if !is_final {
            chunk_idx = chunk_idx.checked_add(1).ok_or_else(|| GzeError::Corrupt("Archive chunk index overflow".to_string()))?;
        }
    }

    check_eof_no_trailing(reader)?;
    writer.flush().map_err(|e| GzeError::Io(format!("Flush error: {}", e)))?;
    Ok(total)
}

fn create_secure_temp_file(out_path: &Path) -> Result<(PathBuf, File), String> {
    let pid = std::process::id();
    for _ in 0..16 {
        let mut rnd = [0u8; 6];
        OsRng.fill_bytes(&mut rnd);
        let hex: String = rnd.iter().map(|b| format!("{:02x}", b)).collect();
        let mut os: OsString = out_path.as_os_str().to_os_string();
        os.push(format!(".sqtmp.{}.{}", pid, hex));
        let tmp_path = PathBuf::from(os);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        match opts.open(&tmp_path) {
            Ok(f) => return Ok((tmp_path, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("Error creating '{}': {}", tmp_path.display(), e)),
        }
    }
    Err(format!("Could not allocate temporary file for '{}'", out_path.display()))
}

fn spawn_pipe_drainer<R: Read + Send + 'static>(pipe: Option<R>) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    })
}

fn kill_and_reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn format_bytes(bytes: u64) -> String {
    let mut val = bytes as f64;
    for unit in ["B", "KB", "MB", "GB", "TB"] {
        if val < 1024.0 || unit == "TB" {
            return if unit == "B" { format!("{} B", bytes) } else { format!("{:.2} {}", val, unit) };
        }
        val /= 1024.0;
    }
    format!("{} B", bytes)
}

fn export_encrypted_image(image: &str, out_path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(out_path)
        && meta.file_type().is_symlink()
    {
        eprintln!("{}", color::bold_red(&format!("Error: refusing to overwrite symlink '{}'", out_path.display())));
        std::process::exit(1);
    }

    let inspect = Command::new("docker").args(["image", "inspect", "--", image]).stdout(Stdio::null()).stderr(Stdio::piped()).output();
    match inspect {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr);
            eprintln!("{}", color::bold_red(&format!("Error: docker image '{}' not found locally: {}", image, err.trim())));
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error running docker: {}", e)));
            std::process::exit(1);
        }
    }

    let mut password = match secret_crypto::read_password_confirmed("password to encrypt: ", "confirm password: ") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error: {}", e)));
            std::process::exit(1);
        }
    };

    let cancel = Arc::new(AtomicBool::new(false));
    #[cfg(unix)]
    {
        let _ = signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&cancel));
        let _ = signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&cancel));
        let _ = signal_hook::flag::register(signal_hook::consts::SIGHUP, Arc::clone(&cancel));
    }

    println!(
        "{} {} -> {}",
        color::bold_green("exporting & encrypting:"),
        color::cyan(image),
        color::yellow(&out_path.display().to_string())
    );

    let (tmp_path, out_file) = match create_secure_temp_file(out_path) {
        Ok(pair) => pair,
        Err(e) => {
            secret_crypto::zeroize_string(&mut password);
            eprintln!("{}", color::bold_red(&e));
            std::process::exit(1);
        }
    };

    let mut save_child = match Command::new("docker").args(["save", "--", image]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
        Ok(c) => c,
        Err(e) => {
            secret_crypto::zeroize_string(&mut password);
            let _ = fs::remove_file(&tmp_path);
            eprintln!("{}", color::bold_red(&format!("Error spawning docker save: {}", e)));
            std::process::exit(1);
        }
    };

    let save_stderr_handle = spawn_pipe_drainer(save_child.stderr.take());
    let Some(save_stdout) = save_child.stdout.take() else {
        secret_crypto::zeroize_string(&mut password);
        kill_and_reap(&mut save_child);
        let _ = fs::remove_file(&tmp_path);
        eprintln!("{}", color::bold_red("Error capturing docker save stdout"));
        std::process::exit(1);
    };

    let mut gzip_child = match Command::new("gzip").stdin(Stdio::from(save_stdout)).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
        Ok(c) => c,
        Err(e) => {
            secret_crypto::zeroize_string(&mut password);
            kill_and_reap(&mut save_child);
            let _ = fs::remove_file(&tmp_path);
            eprintln!("{}", color::bold_red(&format!("Error spawning gzip: {}", e)));
            std::process::exit(1);
        }
    };

    let gzip_stderr_handle = spawn_pipe_drainer(gzip_child.stderr.take());

    let enc_result = {
        let Some(mut gzip_stdout) = gzip_child.stdout.take() else {
            secret_crypto::zeroize_string(&mut password);
            kill_and_reap(&mut gzip_child);
            kill_and_reap(&mut save_child);
            let _ = fs::remove_file(&tmp_path);
            eprintln!("{}", color::bold_red("Error capturing gzip stdout"));
            std::process::exit(1);
        };
        let mut writer = BufWriter::with_capacity(128 * 1024, out_file);
        let res = encrypt_stream(&mut gzip_stdout, &mut writer, &password, Some(&cancel));
        secret_crypto::zeroize_string(&mut password);
        // Drop gzip_stdout and writer here BEFORE waiting on child processes to prevent deadlocks
        if res.is_ok()
            && let Ok(inner_file) = writer.into_inner()
        {
            let _ = inner_file.sync_all();
        }
        res
    };

    if enc_result.is_err() {
        kill_and_reap(&mut gzip_child);
        kill_and_reap(&mut save_child);
    }

    let gzip_status = gzip_child.wait();
    let save_status = save_child.wait();
    let gzip_stderr = gzip_stderr_handle.join().unwrap_or_default();
    let save_stderr = save_stderr_handle.join().unwrap_or_default();

    let save_ok = save_status.as_ref().is_ok_and(|s| s.success());
    let gzip_ok = gzip_status.as_ref().is_ok_and(|s| s.success());

    match (enc_result, save_ok, gzip_ok) {
        (Ok(written_bytes), true, true) => {
            if let Err(e) = fs::rename(&tmp_path, out_path) {
                let _ = fs::remove_file(&tmp_path);
                eprintln!("{}", color::bold_red(&format!("Error finalizing '{}': {}", out_path.display(), e)));
                std::process::exit(1);
            }
            println!(
                "{} {} {}",
                color::bold_green("✓ exported & encrypted:"),
                color::cyan(&out_path.display().to_string()),
                color::gray(&format!("({})", format_bytes(written_bytes)))
            );
        }
        (enc_res, _, _) => {
            let _ = fs::remove_file(&tmp_path);
            if let Err(e) = enc_res {
                eprintln!("{}", color::bold_red(&format!("Encryption error: {}", e.message())));
            }
            if !save_ok && !save_stderr.is_empty() {
                eprintln!("{}", color::red(&format!("docker save failed: {}", String::from_utf8_lossy(&save_stderr).trim())));
            }
            if !gzip_ok && !gzip_stderr.is_empty() {
                eprintln!("{}", color::red(&format!("gzip failed: {}", String::from_utf8_lossy(&gzip_stderr).trim())));
            }
            std::process::exit(1);
        }
    }
}

fn import_encrypted_image(archive_path: &Path) {
    if !is_gze_archive_file(archive_path) {
        eprintln!("{}", color::bold_red(&format!("Error: '{}' is not a valid sq -gze encrypted archive", archive_path.display())));
        std::process::exit(1);
    }

    let file_name = archive_path.file_name().and_then(|n| n.to_str()).unwrap_or("archive");
    let prompt = format!("password to decrypt {}: ", file_name);

    // Authenticate chunk 0 + ALL remaining chunks & EOF BEFORE spawning gzip -d | docker load
    let (mut reader, init) = {
        let mut verified_pair = None;
        for attempt in 0..MAX_DECRYPT_ATTEMPTS {
            let mut password = match secret_crypto::read_password(&prompt) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("{}", color::bold_red(&format!("Error: {}", e)));
                    std::process::exit(1);
                }
            };
            if password.is_empty() {
                eprintln!("{}", color::yellow("cancelled"));
                std::process::exit(1);
            }

            let file = match File::open(archive_path) {
                Ok(f) => f,
                Err(e) => {
                    secret_crypto::zeroize_string(&mut password);
                    eprintln!("{}", color::bold_red(&format!("Error opening '{}': {}", archive_path.display(), e)));
                    std::process::exit(1);
                }
            };
            let mut rdr = BufReader::with_capacity(128 * 1024, file);
            let open_res = open_and_verify_gze(&mut rdr, &password);
            secret_crypto::zeroize_string(&mut password);

            match open_res {
                Ok(verified) => {
                    let after_chunk0 = match rdr.stream_position() {
                        Ok(pos) => pos,
                        Err(e) => {
                            eprintln!("{}", color::bold_red(&format!("Error seeking archive: {}", e)));
                            std::process::exit(1);
                        }
                    };
                    println!("{}", color::gray("verifying archive integrity..."));
                    if let Err(e) = verify_remaining_chunks(&mut rdr, &verified) {
                        eprintln!("{}", color::bold_red(&format!("Archive integrity check failed: {}", e.message())));
                        std::process::exit(1);
                    }
                    if let Err(e) = rdr.seek(SeekFrom::Start(after_chunk0)) {
                        eprintln!("{}", color::bold_red(&format!("Error rewinding archive: {}", e)));
                        std::process::exit(1);
                    }
                    verified_pair = Some((rdr, verified));
                    break;
                }
                Err(GzeError::AuthFailed) => {
                    if attempt + 1 < MAX_DECRYPT_ATTEMPTS {
                        eprintln!("{}", color::red("Incorrect password. Please try again."));
                    } else {
                        eprintln!("{}", color::bold_red(&format!("Incorrect password ({} attempts failed).", MAX_DECRYPT_ATTEMPTS)));
                        std::process::exit(1);
                    }
                }
                Err(other) => {
                    eprintln!("{}", color::bold_red(&format!("error decrypting {}: {}", file_name, other.message())));
                    std::process::exit(1);
                }
            }
        }
        match verified_pair {
            Some(p) => p,
            None => std::process::exit(1),
        }
    };

    println!("{} {}", color::bold_green("decrypting & loading into docker:"), color::cyan(&archive_path.display().to_string()));

    let mut gzip_child = match Command::new("gzip").arg("-d").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error spawning gzip -d: {}", e)));
            std::process::exit(1);
        }
    };

    let gzip_stderr_handle = spawn_pipe_drainer(gzip_child.stderr.take());
    let Some(gzip_stdout) = gzip_child.stdout.take() else {
        kill_and_reap(&mut gzip_child);
        eprintln!("{}", color::bold_red("Error capturing gzip -d stdout"));
        std::process::exit(1);
    };

    let mut load_child =
        match Command::new("docker").arg("load").stdin(Stdio::from(gzip_stdout)).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
            Ok(c) => c,
            Err(e) => {
                kill_and_reap(&mut gzip_child);
                eprintln!("{}", color::bold_red(&format!("Error spawning docker load: {}", e)));
                std::process::exit(1);
            }
        };

    // Drain load_child stdout & stderr concurrently to prevent pipe deadlocks
    let load_stdout_handle = spawn_pipe_drainer(load_child.stdout.take());
    let load_stderr_handle = spawn_pipe_drainer(load_child.stderr.take());

    let dec_res = {
        let Some(mut gzip_stdin) = gzip_child.stdin.take() else {
            kill_and_reap(&mut gzip_child);
            kill_and_reap(&mut load_child);
            eprintln!("{}", color::bold_red("Error opening gzip -d stdin"));
            std::process::exit(1);
        };
        decrypt_stream_remainder(&mut reader, &mut gzip_stdin, init)
    };

    if dec_res.is_err() {
        kill_and_reap(&mut gzip_child);
        kill_and_reap(&mut load_child);
    }

    let gzip_status = gzip_child.wait();
    let load_status = load_child.wait();
    let gzip_stderr = gzip_stderr_handle.join().unwrap_or_default();
    let load_stdout = load_stdout_handle.join().unwrap_or_default();
    let load_stderr = load_stderr_handle.join().unwrap_or_default();

    let gzip_ok = gzip_status.as_ref().is_ok_and(|s| s.success());
    let load_ok = load_status.as_ref().is_ok_and(|s| s.success());

    match (dec_res, gzip_ok, load_ok) {
        (Ok(_), true, true) => {
            let msg = String::from_utf8_lossy(&load_stdout).trim().to_string();
            if !msg.is_empty() {
                println!("{}", msg);
            }
            println!("{}", color::bold_green("✓ decrypted & loaded docker image successfully"));
        }
        (dec, _, _) => {
            if let Err(e) = dec {
                eprintln!("{}", color::bold_red(&format!("Decryption error: {}", e.message())));
            }
            if !gzip_ok && !gzip_stderr.is_empty() {
                eprintln!("{}", color::red(&format!("gzip -d failed: {}", String::from_utf8_lossy(&gzip_stderr).trim())));
            }
            if !load_ok && !load_stderr.is_empty() {
                eprintln!("{}", color::red(&format!("docker load failed: {}", String::from_utf8_lossy(&load_stderr).trim())));
            }
            std::process::exit(1);
        }
    }
}

pub fn exec_docker_ps(args: &[String]) {
    let mut is_compact = false;
    let mut filtered_args = Vec::new();

    for arg in args {
        if arg == "--compact" || arg == "-c" {
            is_compact = true;
        } else {
            filtered_args.push(arg.clone());
        }
    }

    let mut cmd_args = vec!["ps".to_string()];
    cmd_args.extend(filtered_args.iter().cloned());

    let output = match run_docker_captured(&cmd_args) {
        Ok(o) => o,
        Err(code) => std::process::exit(code),
    };

    if has_raw_passthrough_flag(&filtered_args) {
        print!("{}", output);
        return;
    }

    let headers = if is_compact { vec!["NAMES", "STATUS", "PORTS"] } else { vec!["CREATED", "IMAGE", "NAMES", "STATUS", "PORTS"] };
    let mut loaded = util::table_loader(&output, &headers);

    for row in &mut loaded {
        if let Some(ports) = row.get_mut("PORTS") {
            *ports = format_ports(ports);
        }
    }

    let items = util::table_to_items(&loaded, &headers);
    util::print(util::table_print(&headers, &items));
}

#[derive(Debug, PartialEq, Eq)]
enum ComposeAction {
    Help,
    Ps { global_args: Vec<String>, ps_args: Vec<String>, is_compact: bool },
    PassThrough(Vec<String>),
}

fn is_compose_value_flag(arg: &str) -> bool {
    matches!(
        arg,
        "-f" | "--file"
            | "-p"
            | "--project-name"
            | "--profile"
            | "--env-file"
            | "--project-directory"
            | "--progress"
            | "--ansi"
            | "--parallel"
    )
}

fn parse_compose_args(args: &[String]) -> ComposeAction {
    if args.first().is_some_and(|a| a == "--help" || a == "-h" || a == "help") {
        return ComposeAction::Help;
    }

    let mut global_args: Vec<String> = Vec::new();
    let mut ps_args: Vec<String> = Vec::new();
    let mut is_compact = false;
    let mut saw_ps = false;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if !saw_ps {
            if arg == "--version" || arg == "-v" {
                return ComposeAction::PassThrough(args.to_vec());
            } else if arg == "ps" {
                saw_ps = true;
                i += 1;
            } else if arg == "--compact" || arg == "-c" {
                is_compact = true;
                i += 1;
            } else if is_compose_value_flag(arg) && i + 1 < args.len() {
                global_args.push(arg.clone());
                global_args.push(args[i + 1].clone());
                i += 2;
            } else if arg.starts_with('-') {
                global_args.push(arg.clone());
                i += 1;
            } else {
                return ComposeAction::PassThrough(args.to_vec());
            }
        } else if arg == "--compact" || arg == "-c" {
            is_compact = true;
            i += 1;
        } else if arg == "--help" || arg == "-h" {
            return ComposeAction::Help;
        } else {
            ps_args.push(arg.clone());
            i += 1;
        }
    }

    let has_all = ps_args.iter().any(|a| a == "-a" || a == "--all");
    if !has_all {
        ps_args.insert(0, "-a".to_string());
    }

    ComposeAction::Ps { global_args, ps_args, is_compact }
}

pub fn exec_docker_compose(args: &[String]) {
    match parse_compose_args(args) {
        ComposeAction::Help => {
            let options = color::bold_green("options:");
            util::print(format!(
                r#"
info : execute docker compose cli (ps defaults to -a to show all containers)
usage: sq docker compose [ps] [options]
       sq docker compose <subcommand> [args...]

{options}
  ps              list all compose containers (adds -a automatically)
  -c, --compact   compact output (NAME, STATUS, PORTS); implies 'ps'"#
            ));
        }
        ComposeAction::PassThrough(raw_args) => {
            let status = Command::new("docker")
                .arg("compose")
                .args(&raw_args)
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .status();
            match status {
                Ok(s) if !s.success() => std::process::exit(s.code().unwrap_or(1)),
                Err(e) => {
                    eprintln!("{}", color::bold_red(&format!("Error running docker compose: {}", e)));
                    std::process::exit(1);
                }
                _ => {}
            }
        }
        ComposeAction::Ps { global_args, ps_args, is_compact } => {
            let mut cmd_args = vec!["compose".to_string()];
            cmd_args.extend(global_args);
            cmd_args.push("ps".to_string());
            cmd_args.extend(ps_args.iter().cloned());

            let output = match run_docker_captured(&cmd_args) {
                Ok(o) => o,
                Err(code) => std::process::exit(code),
            };

            if has_raw_passthrough_flag(&ps_args) {
                print!("{}", output);
                return;
            }

            let headers = if is_compact { vec!["NAME", "STATUS", "PORTS"] } else { vec!["CREATED", "IMAGE", "NAME", "STATUS", "PORTS"] };
            let mut loaded = util::table_loader(&output, &headers);

            for row in &mut loaded {
                if let Some(ports) = row.get_mut("PORTS") {
                    *ports = format_ports(ports);
                }
            }

            let items = util::table_to_items(&loaded, &headers);
            util::print(util::table_print(&headers, &items));
        }
    }
}

fn format_ports(raw_ports: &str) -> String {
    if raw_ports.trim().is_empty() {
        return String::new();
    }

    let mut formatted: Vec<String> = Vec::new();
    for item in raw_ports.split(',') {
        let item = item.trim();
        let Some((left, right)) = item.split_once("->") else {
            continue;
        };
        let container_port = right.split('/').next().unwrap_or(right).trim();
        let (bind, host_port) = match left.rsplit_once(':') {
            Some((b, p)) => (b.trim(), p.trim()),
            None => continue,
        };
        if host_port.is_empty() || container_port.is_empty() {
            continue;
        }

        let core_mapping = if host_port == container_port { host_port.to_string() } else { format!("{}->{}", host_port, container_port) };
        let label = if bind == "0.0.0.0" || bind == "::" || bind == "[::]" { core_mapping } else { format!("{}:{}", bind, core_mapping) };
        add_port_mapping(&mut formatted, &label);
    }

    if formatted.is_empty() { raw_ports.to_string() } else { formatted.join(", ") }
}

fn add_port_mapping(formatted: &mut Vec<String>, mapping: &str) {
    if formatted.contains(&mapping.to_string()) {
        return;
    }

    if let Some((p_start, p_end)) = parse_port_range(mapping) {
        for existing in formatted.iter() {
            if parse_port_range(existing).is_some_and(|(e_start, e_end)| e_start <= p_start && e_end >= p_end) {
                return;
            }
        }

        formatted.retain(|existing| !parse_port_range(existing).is_some_and(|(e_start, e_end)| p_start <= e_start && p_end >= e_end));
    }

    formatted.push(mapping.to_string());
}

fn parse_port_range(s: &str) -> Option<(u32, u32)> {
    if s.contains(':') || s.contains("->") {
        return None;
    }
    if s.contains('-') {
        let parts: Vec<&str> = s.split('-').collect();
        if parts.len() == 2 {
            let start = parts[0].trim().parse::<u32>().ok()?;
            let end = parts[1].trim().parse::<u32>().ok()?;
            return Some((start, end));
        }
    } else if let Ok(port) = s.trim().parse::<u32>() {
        return Some((port, port));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_compose_args() {
        let to_vec = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();

        assert_eq!(
            parse_compose_args(&to_vec(&["ps"])),
            ComposeAction::Ps { global_args: vec![], ps_args: to_vec(&["-a"]), is_compact: false }
        );
        assert_eq!(
            parse_compose_args(&to_vec(&["-c"])),
            ComposeAction::Ps { global_args: vec![], ps_args: to_vec(&["-a"]), is_compact: true }
        );
        assert_eq!(
            parse_compose_args(&to_vec(&["-f", "my dir/compose.yml", "ps", "-c"])),
            ComposeAction::Ps { global_args: to_vec(&["-f", "my dir/compose.yml"]), ps_args: to_vec(&["-a"]), is_compact: true }
        );
        assert_eq!(parse_compose_args(&to_vec(&["up", "-d"])), ComposeAction::PassThrough(to_vec(&["up", "-d"])));
        assert_eq!(parse_compose_args(&to_vec(&["--version"])), ComposeAction::PassThrough(to_vec(&["--version"])));
    }

    #[test]
    fn test_format_ports_preserves_localhost_and_deduplicates_ranges() {
        assert_eq!(format_ports("0.0.0.0:8080->80/tcp, [::]:8080->80/tcp, 127.0.0.1:5432->5432/tcp"), "8080->80, 127.0.0.1:5432");
        assert_eq!(format_ports("0.0.0.0:8000->8000/tcp, 0.0.0.0:8001->8001/tcp, 0.0.0.0:8000-8002->8000-8002/tcp"), "8000-8002");
    }

    #[test]
    fn test_default_gze_output_filename() {
        assert_eq!(default_gze_output_filename("my-image:latest"), "my-image.tar.gz.enc");
        assert_eq!(default_gze_output_filename("my-image:1.2.3"), "my-image-1.2.3.tar.gz.enc");
        assert_eq!(default_gze_output_filename("ghcr.io/andypangaribuan/supervise-web:1.0"), "supervise-web-1.0.tar.gz.enc");
    }

    #[test]
    fn test_gze_stream_encrypt_decrypt_multichunk_and_tamper_detection() {
        // Multi-chunk payload (> 2 chunks of 64 KB)
        let original: Vec<u8> = (0..(GZE_CHUNK_SIZE * 2 + 1234)).map(|i| (i % 251) as u8).collect();
        let mut encrypted = Vec::new();
        encrypt_stream(&mut original.as_slice(), &mut encrypted, "secret-pass", None).expect("encrypt failed");
        assert!(encrypted.starts_with(GZE_MAGIC));

        // Wrong password fails immediately during header/chunk-0 verification
        let mut wrong_rdr = encrypted.as_slice();
        assert!(matches!(open_and_verify_gze(&mut wrong_rdr, "wrong-pass"), Err(GzeError::AuthFailed)));

        // Full verification pass succeeds on authentic archive
        let mut verify_rdr = encrypted.as_slice();
        let v_init = open_and_verify_gze(&mut verify_rdr, "secret-pass").expect("verify failed");
        assert!(verify_remaining_chunks(&mut verify_rdr, &v_init).is_ok());

        // Correct password round-trips identically
        let mut ok_rdr = encrypted.as_slice();
        let init = open_and_verify_gze(&mut ok_rdr, "secret-pass").expect("verify failed");
        let mut decrypted = Vec::new();
        decrypt_stream_remainder(&mut ok_rdr, &mut decrypted, init).expect("decrypt failed");
        assert_eq!(decrypted, original);

        // Trailing data is rejected BEFORE plaintext release during verify_remaining_chunks
        let mut with_trailing = encrypted.clone();
        with_trailing.extend_from_slice(b"EXTRA");
        let mut trail_rdr = with_trailing.as_slice();
        let init_tr = open_and_verify_gze(&mut trail_rdr, "secret-pass").expect("chunk 0 valid");
        assert!(matches!(verify_remaining_chunks(&mut trail_rdr, &init_tr), Err(GzeError::Corrupt(_))));

        // Truncated archive is rejected during verify_remaining_chunks
        let truncated = &encrypted[..encrypted.len() - 10];
        let mut trunc_rdr = truncated;
        let init_t = open_and_verify_gze(&mut trunc_rdr, "secret-pass").expect("chunk 0 valid");
        assert!(verify_remaining_chunks(&mut trunc_rdr, &init_t).is_err());
    }
}
