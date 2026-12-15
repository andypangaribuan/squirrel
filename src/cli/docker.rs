/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use crate::cli::git_account;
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
        "push" => exec_docker_push(&args[1..]),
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
  compose   execute docker compose cli   opt: ps, -c/--compact (uses -a)
  push      push image with single-use sq git account auth (e.g. ghcr.io)"#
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
        // Drop gzip_stdout and writer here BEFORE waiting on child processes to prevent deadlocks.
        // A failed final flush or fsync means the archive on disk may be incomplete: fail the export.
        match res {
            Ok(n) => match writer.into_inner() {
                Ok(inner_file) => {
                    inner_file.sync_all().map(|_| n).map_err(|e| GzeError::Io(format!("Failed to sync archive to disk: {}", e)))
                }
                Err(e) => Err(GzeError::Io(format!("Failed to flush archive: {}", e.error()))),
            },
            Err(e) => Err(e),
        }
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
  -c, --compact   compact output (NAME, VERSION, STATUS, PORTS); implies 'ps'
                  VERSION is the image tag (app:v1.2.3 -> v1.2.3)"#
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

            // compact mode reads IMAGE only to derive VERSION from its tag
            let (read_headers, headers) = if is_compact {
                (vec!["NAME", "IMAGE", "STATUS", "PORTS"], vec!["NAME", "VERSION", "STATUS", "PORTS"])
            } else {
                let all = vec!["CREATED", "IMAGE", "NAME", "STATUS", "PORTS"];
                (all.clone(), all)
            };
            let mut loaded = util::table_loader(&output, &read_headers);

            for row in &mut loaded {
                if let Some(ports) = row.get_mut("PORTS") {
                    *ports = format_ports(ports);
                }
                if is_compact {
                    let version = image_version(row.get("IMAGE").map(String::as_str).unwrap_or(""));
                    row.insert("VERSION".to_string(), version);
                }
            }

            let items = util::table_to_items(&loaded, &headers);
            util::print(util::table_print(&headers, &items));
        }
    }
}

/// The version part of an image reference: its tag (`ghcr.io/org/app:v1.2.3` -> `v1.2.3`).
/// A registry port is not a tag (`localhost:5000/app` -> `latest`). Without a tag Docker uses
/// `latest`; an image pinned only by digest shows its first 12 digest characters.
fn image_version(image: &str) -> String {
    let image = image.trim();
    if image.is_empty() {
        return String::new();
    }
    let (name, digest) = match image.split_once('@') {
        Some((name, digest)) => (name, Some(digest)),
        None => (image, None),
    };
    let last = name.rsplit('/').next().unwrap_or(name);
    if let Some((_, tag)) = last.rsplit_once(':')
        && !tag.is_empty()
    {
        return tag.to_string();
    }
    match digest {
        Some(digest) => {
            let (algo, hex) = digest.split_once(':').unwrap_or(("sha256", digest));
            format!("{}:{}", algo, hex.chars().take(12).collect::<String>())
        }
        None => "latest".to_string(),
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

#[derive(Debug, PartialEq, Eq)]
struct ParsedDockerPushArgs {
    image: String,
    account_flag: Option<String>,
    force_choose: bool,
    registry_override: Option<String>,
    all_tags: bool,
    docker_args: Vec<String>,
}

fn docker_push_flag_takes_value(flag: &str) -> bool {
    matches!(flag, "--platform")
}

fn parse_docker_push_args(args: &[String]) -> Result<ParsedDockerPushArgs, String> {
    let mut account_flag: Option<String> = None;
    let mut force_choose = false;
    let mut registry_override: Option<String> = None;
    let mut all_tags = false;
    let mut docker_args: Vec<String> = Vec::new();
    let mut positional: Vec<String> = Vec::new();
    let mut after_double_dash = false;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if after_double_dash {
            positional.push(arg.clone());
            i += 1;
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if arg == "-a" || arg == "--account" {
            if i + 1 >= args.len() {
                return Err(format!("{} requires an account name", arg));
            }
            account_flag = Some(args[i + 1].clone());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--account=") {
            if val.is_empty() {
                return Err("--account requires an account name".to_string());
            }
            account_flag = Some(val.to_string());
            i += 1;
        } else if arg == "-c" || arg == "--choose" {
            force_choose = true;
            i += 1;
        } else if arg == "-r" || arg == "--registry" {
            if i + 1 >= args.len() {
                return Err(format!("{} requires a registry host", arg));
            }
            registry_override = Some(args[i + 1].clone());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--registry=") {
            if val.is_empty() {
                return Err("--registry requires a registry host".to_string());
            }
            registry_override = Some(val.to_string());
            i += 1;
        } else if arg == "--all-tags" {
            all_tags = true;
            docker_args.push(arg.clone());
            i += 1;
        } else if arg.starts_with('-') {
            docker_args.push(arg.clone());
            if docker_push_flag_takes_value(arg) {
                if i + 1 >= args.len() {
                    return Err(format!("{} requires a value", arg));
                }
                docker_args.push(args[i + 1].clone());
                i += 2;
            } else {
                i += 1;
            }
        } else {
            positional.push(arg.clone());
            i += 1;
        }
    }

    let image = positional.first().cloned().ok_or_else(|| "image name is required (e.g. ghcr.io/user/app:1.0.0)".to_string())?;
    if positional.len() > 1 {
        return Err(format!("unexpected extra argument: {}", positional[1]));
    }
    if image.is_empty() || image.starts_with('-') || image.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!("invalid docker image reference '{}'", image));
    }

    Ok(ParsedDockerPushArgs { image, account_flag, force_choose, registry_override, all_tags, docker_args })
}

fn extract_docker_registry(image: &str) -> String {
    let without_digest = image.split('@').next().unwrap_or(image);
    if let Some((first, _rest)) = without_digest.split_once('/')
        && (first.contains('.') || first.contains(':') || first.eq_ignore_ascii_case("localhost"))
    {
        return first.to_string();
    }
    "docker.io".to_string()
}

fn is_valid_registry_host(registry: &str) -> bool {
    !registry.is_empty()
        && !registry.starts_with('-')
        && !registry.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@' | '\\'))
}

fn resolve_docker_host() -> Option<String> {
    if let Ok(host) = std::env::var("DOCKER_HOST")
        && !host.trim().is_empty()
    {
        return Some(host.trim().to_string());
    }

    let out = Command::new("docker")
        .args(["context", "inspect", "--format", "{{.Endpoints.docker.Host}}"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;

    if out.status.success() {
        let host = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !host.is_empty() {
            return Some(host);
        }
    }
    None
}

fn secure_wipe_file(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_symlink()
        && meta.is_file()
    {
        let len = meta.len() as usize;
        if len > 0
            && let Ok(mut f) = OpenOptions::new().write(true).open(path)
        {
            let zeros = vec![0u8; len.min(64 * 1024)];
            let mut remaining = len;
            while remaining > 0 {
                let chunk = remaining.min(zeros.len());
                if f.write_all(&zeros[..chunk]).is_err() {
                    break;
                }
                remaining -= chunk;
            }
            let _ = f.sync_all();
        }
        let _ = fs::remove_file(path);
    }
}

struct EphemeralDockerConfigGuard {
    dir: PathBuf,
    registry: String,
    docker_host: Option<String>,
    cleaned: bool,
}

impl EphemeralDockerConfigGuard {
    fn create(registry: String, docker_host: Option<String>) -> Result<Self, String> {
        let base = std::env::var("XDG_RUNTIME_DIR")
            .ok()
            .filter(|s| !s.is_empty() && Path::new(s).is_absolute())
            .map(PathBuf::from)
            .or_else(|| std::env::var("TMPDIR").ok().filter(|s| !s.is_empty() && Path::new(s).is_absolute()).map(PathBuf::from))
            .unwrap_or_else(std::env::temp_dir);

        let pid = std::process::id();
        for _ in 0..32 {
            let mut rand_bytes = [0u8; 8];
            OsRng.fill_bytes(&mut rand_bytes);
            let hex: String = rand_bytes.iter().map(|b| format!("{:02x}", b)).collect();
            let candidate = base.join(format!("sq-docker-auth-{}-{}", pid, hex));

            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&candidate) {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700));
                    }
                    return Ok(Self { dir: candidate, registry, docker_host, cleaned: false });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("Failed to create temporary Docker auth directory in '{}': {}", base.display(), e)),
            }
        }

        Err("Failed to allocate unique temporary Docker auth directory".to_string())
    }

    fn apply_env(&self, cmd: &mut Command) {
        cmd.env("DOCKER_CONFIG", &self.dir);
        if let Some(ref host) = self.docker_host {
            cmd.env("DOCKER_HOST", host);
        }
    }

    fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;

        // Belt-and-suspenders logout inside the ephemeral config dir (never touches ~/.docker/config.json)
        let mut logout = Command::new("docker");
        self.apply_env(&mut logout);
        let _ = logout.args(["logout", &self.registry]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();

        // Zero-overwrite ephemeral config.json before unlinking and deleting the temporary directory
        secure_wipe_file(&self.dir.join("config.json"));
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Drop for EphemeralDockerConfigGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

#[cfg(unix)]
fn setup_interrupt_handler(interrupted: Arc<AtomicBool>) -> Option<signal_hook::iterator::Handle> {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
    use signal_hook::iterator::Signals;
    let Ok(mut signals) = Signals::new([SIGINT, SIGTERM, SIGHUP]) else {
        return None;
    };
    let handle = signals.handle();
    thread::spawn(move || {
        if signals.forever().next().is_some() {
            interrupted.store(true, Ordering::SeqCst);
        }
    });
    Some(handle)
}

#[cfg(not(unix))]
fn setup_interrupt_handler(_interrupted: Arc<AtomicBool>) -> Option<()> {
    None
}

fn print_push_help() {
    let arguments = color::bold_green("arguments:");
    let options = color::bold_green("options:");
    util::print(format!(
        r#"
info : push a docker image using single-use authentication from 'sq git account' (removed immediately after push)
usage: sq docker push <image> [options] [extra docker push args...]

{arguments}
  image             full image reference (e.g. ghcr.io/andypangaribuan/clog:3.0.9)

{options}
  -a, --account     [+name] use specific sq git account directly without fzf
  -c, --choose      force interactive fzf account picker even if repo has a saved account
  -r, --registry    [+host] override registry host (default: inferred from image, e.g. ghcr.io)
  --all-tags        push all tags of the image repository
  -h, --help        show this help message"#
    ));
}

pub fn exec_docker_push(args: &[String]) {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_push_help();
        return;
    }

    let parsed = match parse_docker_push_args(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error: {}", e)));
            print_push_help();
            std::process::exit(1);
        }
    };

    let registry = parsed.registry_override.clone().unwrap_or_else(|| extract_docker_registry(&parsed.image));
    if !is_valid_registry_host(&registry) {
        eprintln!("{}", color::bold_red(&format!("Error: invalid registry host '{}'", registry)));
        std::process::exit(1);
    }

    // Verify local image exists before prompting for encryption key (skip when pushing --all-tags)
    if !parsed.all_tags {
        let inspect = Command::new("docker")
            .args(["image", "inspect", &parsed.image])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output();
        match inspect {
            Ok(o) if o.status.success() => {}
            Ok(o) => {
                let err = String::from_utf8_lossy(&o.stderr);
                let msg = err.trim();
                if msg.is_empty() {
                    eprintln!("{}", color::bold_red(&format!("Error: local docker image '{}' not found", parsed.image)));
                } else {
                    eprintln!("{}", color::bold_red(msg));
                }
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("{}", color::bold_red(&format!("Error running docker: {}", e)));
                std::process::exit(1);
            }
        }
    }

    let docker_host = resolve_docker_host();

    let unlocked = match git_account::select_and_unlock_account(
        parsed.account_flag.as_deref(),
        parsed.force_choose,
        "docker push account: ",
        &registry,
    ) {
        Some(acc) => acc,
        None => return,
    };

    // Catch Ctrl+C / SIGTERM / SIGHUP BEFORE the ephemeral auth dir exists: a signal with the default action
    // would kill sq without running the guard's cleanup and leave config.json (with the PAT) on disk.
    // Installed after the account unlock so Ctrl+C at the key prompt still cancels normally.
    let interrupted = Arc::new(AtomicBool::new(false));
    let signal_handle = setup_interrupt_handler(Arc::clone(&interrupted));

    let mut auth_guard = match EphemeralDockerConfigGuard::create(registry.clone(), docker_host) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("{}", color::bold_red(&e));
            std::process::exit(1);
        }
    };

    // Authenticate into the isolated ephemeral DOCKER_CONFIG directory (never touches ~/.docker/config.json or OS keychain)
    let mut login_cmd = Command::new("docker");
    auth_guard.apply_env(&mut login_cmd);
    login_cmd
        .args(["login", "--username", &unlocked.username, "--password-stdin", &registry])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut login_child = match login_cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            auth_guard.cleanup();
            eprintln!("{}", color::bold_red(&format!("Error spawning docker login: {}", e)));
            std::process::exit(1);
        }
    };

    if let Some(mut stdin) = login_child.stdin.take() {
        let mut payload = format!("{}\n", unlocked.token);
        let _ = stdin.write_all(payload.as_bytes());
        secret_crypto::zeroize_string(&mut payload);
    }

    let login_out = match login_child.wait_with_output() {
        Ok(o) => o,
        Err(e) => {
            auth_guard.cleanup();
            eprintln!("{}", color::bold_red(&format!("Error waiting for docker login: {}", e)));
            std::process::exit(1);
        }
    };

    let login_username = unlocked.username.clone();
    let login_account_name = unlocked.name.clone();
    if !login_out.status.success() {
        let raw_err = String::from_utf8_lossy(&login_out.stderr);
        let raw_out = String::from_utf8_lossy(&login_out.stdout);
        let msg = if !raw_err.trim().is_empty() { raw_err.trim() } else { raw_out.trim() };
        let safe_msg = git_account::redact_secret(msg, &unlocked.token);
        drop(unlocked);
        auth_guard.cleanup();
        eprintln!("{}", color::bold_red(&format!("✗ docker login to '{}' failed: {}", registry, safe_msg)));
        if registry.eq_ignore_ascii_case("ghcr.io") {
            eprintln!("{}", color::yellow("Tip: ensure your PAT has the 'write:packages' scope (update it via 'sq git edit')."));
        }
        std::process::exit(login_out.status.code().unwrap_or(1));
    }

    // Zeroize decrypted PAT from memory immediately after ephemeral login succeeds
    drop(unlocked);

    println!(
        "{} {} {}",
        color::bold_green("✓ authenticated:"),
        color::cyan(&format!("{} ({})", registry, login_username)),
        color::gray(&format!("[account: {}, single-use ephemeral session]", login_account_name))
    );

    if interrupted.load(Ordering::SeqCst) {
        if let Some(h) = signal_handle {
            h.close();
        }
        auth_guard.cleanup();
        eprintln!("{}", color::yellow("cancelled"));
        std::process::exit(130);
    }

    let mut push_cmd = Command::new("docker");
    auth_guard.apply_env(&mut push_cmd);
    push_cmd
        .arg("push")
        .args(&parsed.docker_args)
        .arg(&parsed.image)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let mut push_child = match push_cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            if let Some(h) = signal_handle {
                h.close();
            }
            auth_guard.cleanup();
            eprintln!("{}", color::bold_red(&format!("Error spawning docker push: {}", e)));
            std::process::exit(1);
        }
    };

    let exit_code = loop {
        if interrupted.load(Ordering::SeqCst) {
            #[cfg(unix)]
            if let Ok(raw_pid) = i32::try_from(push_child.id())
                && raw_pid > 1
            {
                unsafe {
                    libc::kill(raw_pid, libc::SIGTERM);
                }
            }
            for _ in 0..10 {
                if let Ok(Some(_)) = push_child.try_wait() {
                    break;
                }
                thread::sleep(std::time::Duration::from_millis(50));
            }
            kill_and_reap(&mut push_child);
            break 130;
        }

        match push_child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(1),
            Ok(None) => thread::sleep(std::time::Duration::from_millis(50)),
            Err(e) => {
                eprintln!("{}", color::bold_red(&format!("Error monitoring docker push: {}", e)));
                kill_and_reap(&mut push_child);
                break 1;
            }
        }
    };

    if let Some(h) = signal_handle {
        h.close();
    }

    auth_guard.cleanup();
    println!("{} {}", color::green("✓ removed single-use docker authentication for:"), color::cyan(&registry));

    if exit_code != 0 {
        if exit_code != 130 && registry.eq_ignore_ascii_case("ghcr.io") {
            eprintln!(
                "{}",
                color::yellow("Tip: if ghcr.io returned unauthorized/denied, verify your PAT includes 'write:packages' ('sq git edit').")
            );
        }
        std::process::exit(exit_code);
    }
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
    fn test_image_version() {
        assert_eq!(image_version("myapp:v1.2.3"), "v1.2.3");
        assert_eq!(image_version("ghcr.io/org/app:1.0"), "1.0");
        assert_eq!(image_version("postgres:16-alpine"), "16-alpine");
        assert_eq!(image_version("nginx"), "latest");
        assert_eq!(image_version("localhost:5000/app"), "latest");
        assert_eq!(image_version("localhost:5000/app:v2"), "v2");
        assert_eq!(image_version("app:v3@sha256:0123456789abcdef0123"), "v3");
        assert_eq!(image_version("app@sha256:0123456789abcdef0123"), "sha256:0123456789ab");
        assert_eq!(image_version("  "), "");
    }

    #[test]
    fn test_compact_compose_table() {
        let output = "NAME   IMAGE                     COMMAND   SERVICE   CREATED       STATUS         PORTS\n\
                      web    ghcr.io/org/web:v1.2.3    \"npm\"     web       2 hours ago   Up 2 hours     0.0.0.0:8080->80/tcp\n\
                      db     postgres:16               \"pg\"      db        2 hours ago   Exited (0)     \n";
        let mut loaded = util::table_loader(output, &["NAME", "IMAGE", "STATUS", "PORTS"]);
        for row in &mut loaded {
            let version = image_version(row.get("IMAGE").map(String::as_str).unwrap_or(""));
            row.insert("VERSION".to_string(), version);
        }
        let items = util::table_to_items(&loaded, &["NAME", "VERSION", "STATUS"]);
        assert_eq!(items, vec![vec!["web", "v1.2.3", "Up 2 hours"], vec!["db", "16", "Exited (0)"]]);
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

    #[test]
    fn test_parse_docker_push_args_and_registry_extraction() {
        let to_vec = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();

        let parsed =
            parse_docker_push_args(&to_vec(&["ghcr.io/andypangaribuan/clog:3.0.9", "-a", "github-x", "--platform", "linux/amd64"]))
                .unwrap();
        assert_eq!(parsed.image, "ghcr.io/andypangaribuan/clog:3.0.9");
        assert_eq!(parsed.account_flag.as_deref(), Some("github-x"));
        assert!(!parsed.force_choose);
        assert!(!parsed.all_tags);
        assert_eq!(parsed.docker_args, vec!["--platform", "linux/amd64"]);

        let all_tags = parse_docker_push_args(&to_vec(&["--all-tags", "-c", "ghcr.io/andypangaribuan/clog"])).unwrap();
        assert!(all_tags.all_tags);
        assert!(all_tags.force_choose);
        assert_eq!(all_tags.image, "ghcr.io/andypangaribuan/clog");

        assert!(parse_docker_push_args(&to_vec(&["-a"])).is_err());
        assert!(parse_docker_push_args(&to_vec(&["-r"])).is_err());
        assert!(parse_docker_push_args(&to_vec(&["--platform"])).is_err());
        assert!(parse_docker_push_args(&to_vec(&["ghcr.io/a/b:1", "extra"])).is_err());

        assert_eq!(extract_docker_registry("ghcr.io/andypangaribuan/clog:3.0.9"), "ghcr.io");
        assert_eq!(extract_docker_registry("registry.gitlab.com/org/app@sha256:deadbeef"), "registry.gitlab.com");
        assert_eq!(extract_docker_registry("localhost:5000/my-app:1.0"), "localhost:5000");
        assert_eq!(extract_docker_registry("andypangaribuan/clog:3.0.9"), "docker.io");
        assert_eq!(extract_docker_registry("nginx:alpine"), "docker.io");

        assert!(is_valid_registry_host("ghcr.io"));
        assert!(is_valid_registry_host("localhost:5000"));
        assert!(!is_valid_registry_host("-evil"));
        assert!(!is_valid_registry_host("ghcr.io/path"));
        assert!(!is_valid_registry_host("ghcr.io\n"));
    }

    #[test]
    fn test_ephemeral_docker_config_guard_creates_0700_and_wipes_on_cleanup() {
        let mut guard = EphemeralDockerConfigGuard::create("ghcr.io".to_string(), None).expect("failed to create guard");
        let dir = guard.dir.clone();
        let cfg = dir.join("config.json");
        assert!(dir.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
        fs::write(&cfg, r#"{"auths":{"ghcr.io":{"auth":"c2VjcmV0"}}}"#).unwrap();
        assert!(cfg.is_file());

        guard.cleanup();
        assert!(!cfg.exists(), "ephemeral config.json must be wiped on cleanup");
        assert!(!dir.exists(), "ephemeral DOCKER_CONFIG dir must be removed on cleanup");
    }
}
