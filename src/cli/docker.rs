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
use sha2::Sha256;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

const GZE_MAGIC: &[u8; 8] = b"SQGZE1\0\0";
const GZE_CHUNK_SIZE: usize = 64 * 1024;
const GZE_PBKDF2_ITERS: u32 = 100_000;
const GZE_MAX_CHUNK_CT_LEN: usize = GZE_CHUNK_SIZE + 1024;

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

pub fn exec_docker_images(args: &[String]) {
    let mut contains_filter: Option<String> = None;
    let mut is_gze = false;
    let mut output_path: Option<String> = None;
    let mut target: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if (arg == "--contains" || arg == "-c") && i + 1 < args.len() {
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
        } else if (arg == "-o" || arg == "--output") && i + 1 < args.len() {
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
        } else if !arg.starts_with('-') && target.is_none() {
            target = Some(arg.clone());
            i += 1;
        } else {
            i += 1;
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

    let (_, output) = util::exec("docker images", true, false);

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
    let looks_like_archive = target.ends_with(".tar.gz.enc") || target.ends_with(".enc") || is_gze_archive_file(path);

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
    buf.clear();
    let mut total = 0;
    let mut tmp = [0u8; 8192];
    while total < max_len {
        let to_read = (max_len - total).min(tmp.len());
        match reader.read(&mut tmp[..to_read]) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                total += n;
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn encrypt_stream<R: Read, W: Write>(reader: &mut R, writer: &mut W, password: &str) -> Result<u64, String> {
    let mut salt = [0u8; 16];
    let mut nonce_prefix = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce_prefix);

    let key = gze_derive_key(password, &salt);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("Cipher init error: {}", e))?;

    writer.write_all(GZE_MAGIC).map_err(|e| format!("Write error: {}", e))?;
    writer.write_all(&salt).map_err(|e| format!("Write error: {}", e))?;
    writer.write_all(&nonce_prefix).map_err(|e| format!("Write error: {}", e))?;

    let mut written: u64 = 32;
    let mut curr = Vec::with_capacity(GZE_CHUNK_SIZE);
    let mut next = Vec::with_capacity(GZE_CHUNK_SIZE);
    read_chunk_exact_or_eof(reader, &mut curr, GZE_CHUNK_SIZE).map_err(|e| format!("Read error: {}", e))?;

    let mut chunk_idx: u32 = 0;
    loop {
        read_chunk_exact_or_eof(reader, &mut next, GZE_CHUNK_SIZE).map_err(|e| format!("Read error: {}", e))?;
        let is_final = next.is_empty();
        let flags: u8 = if is_final { 1 } else { 0 };

        let nonce_bytes = gze_chunk_nonce(&nonce_prefix, chunk_idx);
        let aad = gze_chunk_aad(chunk_idx, flags);
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: &curr, aad: &aad })
            .map_err(|_| "Encryption failed".to_string())?;

        let ct_len = u32::try_from(ct.len()).map_err(|_| "Chunk overflow".to_string())?;
        writer.write_all(&ct_len.to_be_bytes()).map_err(|e| format!("Write error: {}", e))?;
        writer.write_all(&[flags]).map_err(|e| format!("Write error: {}", e))?;
        writer.write_all(&ct).map_err(|e| format!("Write error: {}", e))?;
        written += 5 + ct.len() as u64;

        if is_final {
            break;
        }
        std::mem::swap(&mut curr, &mut next);
        chunk_idx = chunk_idx.checked_add(1).ok_or_else(|| "Archive exceeds maximum supported size".to_string())?;
    }

    writer.flush().map_err(|e| format!("Flush error: {}", e))?;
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
) -> Result<(Vec<u8>, bool), String> {
    let mut meta = [0u8; 5];
    reader.read_exact(&mut meta).map_err(|_| "unexpected end of encrypted file".to_string())?;

    let ct_len = u32::from_be_bytes([meta[0], meta[1], meta[2], meta[3]]) as usize;
    let flags = meta[4];
    if !(16..=GZE_MAX_CHUNK_CT_LEN).contains(&ct_len) || (flags != 0 && flags != 1) {
        return Err("corrupted encrypted archive header".to_string());
    }

    let mut ct = vec![0u8; ct_len];
    reader.read_exact(&mut ct).map_err(|_| "unexpected end of encrypted chunk".to_string())?;

    let nonce_bytes = gze_chunk_nonce(nonce_prefix, chunk_idx);
    let aad = gze_chunk_aad(chunk_idx, flags);
    let plain = cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: &ct, aad: &aad })
        .map_err(|_| "decryption failed (incorrect password or corrupted archive)".to_string())?;

    Ok((plain, flags == 1))
}

fn open_and_verify_gze<R: Read>(reader: &mut R, password: &str) -> Result<GzeDecryptHeader, String> {
    let mut hdr = [0u8; 32];
    reader.read_exact(&mut hdr).map_err(|_| "file is too small to be a valid SQGZE archive".to_string())?;
    if &hdr[0..8] != GZE_MAGIC {
        return Err("file is not a valid sq -gze encrypted archive".to_string());
    }

    let salt = &hdr[8..24];
    let mut nonce_prefix = [0u8; 8];
    nonce_prefix.copy_from_slice(&hdr[24..32]);

    let key = gze_derive_key(password, salt);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("Cipher init error: {}", e))?;
    let (first_chunk, first_is_final) = read_and_decrypt_chunk(reader, &cipher, &nonce_prefix, 0)?;

    Ok(GzeDecryptHeader { cipher, nonce_prefix, first_chunk, first_is_final })
}

fn decrypt_stream_remainder<R: Read, W: Write>(reader: &mut R, writer: &mut W, init: GzeDecryptHeader) -> Result<u64, String> {
    writer.write_all(&init.first_chunk).map_err(|e| format!("Write error: {}", e))?;
    let mut total = init.first_chunk.len() as u64;
    let mut is_final = init.first_is_final;
    let mut chunk_idx: u32 = 1;

    while !is_final {
        let (plain, fin) = read_and_decrypt_chunk(reader, &init.cipher, &init.nonce_prefix, chunk_idx)?;
        writer.write_all(&plain).map_err(|e| format!("Write error: {}", e))?;
        total += plain.len() as u64;
        is_final = fin;
        chunk_idx = chunk_idx.checked_add(1).ok_or_else(|| "Archive chunk index overflow".to_string())?;
    }

    let mut trailing = [0u8; 1];
    if reader.read(&mut trailing).unwrap_or(0) > 0 {
        return Err("unexpected trailing data after final encrypted chunk".to_string());
    }

    writer.flush().map_err(|e| format!("Flush error: {}", e))?;
    Ok(total)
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
    let inspect = Command::new("docker").args(["image", "inspect", image]).stdout(Stdio::null()).stderr(Stdio::piped()).output();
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

    let password = match secret_crypto::read_password("password to encrypt: ") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error: {}", e)));
            std::process::exit(1);
        }
    };
    if password.is_empty() {
        eprintln!("{}", color::bold_red("Error: password cannot be empty"));
        std::process::exit(1);
    }

    let confirm = match secret_crypto::read_password("confirm password: ") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error: {}", e)));
            std::process::exit(1);
        }
    };
    if password != confirm {
        eprintln!("{}", color::bold_red("Error: passwords do not match"));
        std::process::exit(1);
    }

    println!(
        "{} {} -> {}",
        color::bold_green("exporting & encrypting:"),
        color::cyan(image),
        color::yellow(&out_path.display().to_string())
    );

    let tmp_path = out_path.with_extension(format!("enc.tmp.{}", std::process::id()));

    let mut save_child = match Command::new("docker").args(["save", image]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error spawning docker save: {}", e)));
            std::process::exit(1);
        }
    };

    let Some(save_stdout) = save_child.stdout.take() else {
        eprintln!("{}", color::bold_red("Error capturing docker save stdout"));
        std::process::exit(1);
    };

    let mut gzip_child = match Command::new("gzip").stdin(Stdio::from(save_stdout)).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = save_child.kill();
            eprintln!("{}", color::bold_red(&format!("Error spawning gzip: {}", e)));
            std::process::exit(1);
        }
    };

    let Some(mut gzip_stdout) = gzip_child.stdout.take() else {
        let _ = save_child.kill();
        let _ = gzip_child.kill();
        eprintln!("{}", color::bold_red("Error capturing gzip stdout"));
        std::process::exit(1);
    };

    let out_file = match File::create(&tmp_path) {
        Ok(f) => f,
        Err(e) => {
            let _ = save_child.kill();
            let _ = gzip_child.kill();
            eprintln!("{}", color::bold_red(&format!("Error creating '{}': {}", tmp_path.display(), e)));
            std::process::exit(1);
        }
    };
    let mut writer = BufWriter::with_capacity(128 * 1024, out_file);

    let enc_result = encrypt_stream(&mut gzip_stdout, &mut writer, &password);
    drop(writer);

    let gzip_out = gzip_child.wait_with_output();
    let save_out = save_child.wait_with_output();

    let save_ok = save_out.as_ref().is_ok_and(|o| o.status.success());
    let gzip_ok = gzip_out.as_ref().is_ok_and(|o| o.status.success());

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
                eprintln!("{}", color::bold_red(&format!("Encryption error: {}", e)));
            }
            if let Ok(o) = save_out
                && !o.status.success()
            {
                eprintln!("{}", color::red(&format!("docker save failed: {}", String::from_utf8_lossy(&o.stderr).trim())));
            }
            if let Ok(o) = gzip_out
                && !o.status.success()
            {
                eprintln!("{}", color::red(&format!("gzip failed: {}", String::from_utf8_lossy(&o.stderr).trim())));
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

    // Verify password on chunk 0 BEFORE launching gzip / docker load
    let (mut reader, init) = loop {
        let password = match secret_crypto::read_password(&prompt) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("{}", color::bold_red(&format!("Error: {}", e)));
                std::process::exit(1);
            }
        };

        let file = match File::open(archive_path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("{}", color::bold_red(&format!("Error opening '{}': {}", archive_path.display(), e)));
                std::process::exit(1);
            }
        };
        let mut rdr = BufReader::with_capacity(128 * 1024, file);
        match open_and_verify_gze(&mut rdr, &password) {
            Ok(verified) => break (rdr, verified),
            Err(e) => {
                eprintln!("{}", color::red(&format!("error decrypting {}: {}", file_name, e)));
            }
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

    let Some(gzip_stdout) = gzip_child.stdout.take() else {
        let _ = gzip_child.kill();
        eprintln!("{}", color::bold_red("Error capturing gzip -d stdout"));
        std::process::exit(1);
    };

    let mut load_child =
        match Command::new("docker").arg("load").stdin(Stdio::from(gzip_stdout)).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
            Ok(c) => c,
            Err(e) => {
                let _ = gzip_child.kill();
                eprintln!("{}", color::bold_red(&format!("Error spawning docker load: {}", e)));
                std::process::exit(1);
            }
        };

    let dec_res = {
        let Some(mut gzip_stdin) = gzip_child.stdin.take() else {
            let _ = gzip_child.kill();
            let _ = load_child.kill();
            eprintln!("{}", color::bold_red("Error opening gzip -d stdin"));
            std::process::exit(1);
        };
        decrypt_stream_remainder(&mut reader, &mut gzip_stdin, init)
    };

    let gzip_out = gzip_child.wait_with_output();
    let load_out = load_child.wait_with_output();

    let gzip_ok = gzip_out.as_ref().is_ok_and(|o| o.status.success());
    let load_ok = load_out.as_ref().is_ok_and(|o| o.status.success());

    match (dec_res, gzip_ok, load_ok) {
        (Ok(_), true, true) => {
            if let Ok(o) = load_out {
                let msg = String::from_utf8_lossy(&o.stdout).trim().to_string();
                if !msg.is_empty() {
                    println!("{}", msg);
                }
            }
            println!("{}", color::bold_green("✓ decrypted & loaded docker image successfully"));
        }
        (dec, _, _) => {
            if let Err(e) = dec {
                eprintln!("{}", color::bold_red(&format!("Decryption error: {}", e)));
            }
            if let Ok(o) = gzip_out
                && !o.status.success()
            {
                eprintln!("{}", color::red(&format!("gzip -d failed: {}", String::from_utf8_lossy(&o.stderr).trim())));
            }
            if let Ok(o) = load_out
                && !o.status.success()
            {
                eprintln!("{}", color::red(&format!("docker load failed: {}", String::from_utf8_lossy(&o.stderr).trim())));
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

    let cmd = format!("docker ps {}", filtered_args.join(" ")).trim().to_string();
    let (is_error, output) = util::exec(&cmd, true, false);

    if !is_error {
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
}

#[derive(Debug, PartialEq, Eq)]
enum ComposeAction {
    Help,
    Ps { global_args: Vec<String>, ps_args: Vec<String>, is_compact: bool },
    PassThrough(Vec<String>),
}

fn is_compose_value_flag(arg: &str) -> bool {
    matches!(arg, "-f" | "--file" | "-p" | "--project-name" | "--profile" | "--env-file" | "--project-directory" | "--progress" | "--ansi")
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
            if arg == "ps" {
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
            let cmd = format!("docker compose {}", raw_args.join(" ")).trim().to_string();
            util::exec(&cmd, true, true);
        }
        ComposeAction::Ps { global_args, ps_args, is_compact } => {
            let mut parts = vec!["docker".to_string(), "compose".to_string()];
            parts.extend(global_args);
            parts.push("ps".to_string());
            parts.extend(ps_args);
            let cmd = parts.join(" ");

            let (is_error, output) = util::exec(&cmd, true, false);
            if !is_error {
                let headers =
                    if is_compact { vec!["NAME", "STATUS", "PORTS"] } else { vec!["CREATED", "IMAGE", "NAME", "STATUS", "PORTS"] };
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
}

fn format_ports(raw_ports: &str) -> String {
    if raw_ports.trim().is_empty() {
        return String::new();
    }

    let mut formatted: Vec<String> = Vec::new();
    for item in raw_ports.split(',') {
        let item = item.trim();
        if let Some(idx) = item.find("0.0.0.0:") {
            let after_ip = &item[idx + "0.0.0.0:".len()..];
            let port_mapping = match after_ip.find('/') {
                Some(slash_idx) => &after_ip[..slash_idx],
                None => after_ip,
            }
            .trim();

            let port_mapping = if port_mapping.contains("->") {
                let parts: Vec<&str> = port_mapping.split("->").collect();
                if parts.len() == 2 && parts[0] == parts[1] { parts[0] } else { port_mapping }
            } else {
                port_mapping
            };

            if !port_mapping.is_empty() {
                add_port_mapping(&mut formatted, port_mapping);
            }
        }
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

        let mut idx_to_replace = None;
        for (i, existing) in formatted.iter().enumerate() {
            if parse_port_range(existing).is_some_and(|(e_start, e_end)| p_start <= e_start && p_end >= e_end) {
                idx_to_replace = Some(i);
                break;
            }
        }

        if let Some(i) = idx_to_replace {
            formatted[i] = mapping.to_string();
            return;
        }
    }

    formatted.push(mapping.to_string());
}

fn parse_port_range(s: &str) -> Option<(u32, u32)> {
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
            parse_compose_args(&to_vec(&["-f", "compose.yml", "ps", "-c"])),
            ComposeAction::Ps { global_args: to_vec(&["-f", "compose.yml"]), ps_args: to_vec(&["-a"]), is_compact: true }
        );
        assert_eq!(parse_compose_args(&to_vec(&["up", "-d"])), ComposeAction::PassThrough(to_vec(&["up", "-d"])));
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
        encrypt_stream(&mut original.as_slice(), &mut encrypted, "secret-pass").expect("encrypt failed");
        assert!(encrypted.starts_with(GZE_MAGIC));

        // Wrong password fails immediately during header/chunk-0 verification
        let mut wrong_rdr = encrypted.as_slice();
        assert!(open_and_verify_gze(&mut wrong_rdr, "wrong-pass").is_err());

        // Correct password round-trips identically
        let mut ok_rdr = encrypted.as_slice();
        let init = open_and_verify_gze(&mut ok_rdr, "secret-pass").expect("verify failed");
        let mut decrypted = Vec::new();
        decrypt_stream_remainder(&mut ok_rdr, &mut decrypted, init).expect("decrypt failed");
        assert_eq!(decrypted, original);

        // Truncated archive is rejected
        let truncated = &encrypted[..encrypted.len() - 10];
        let mut trunc_rdr = truncated;
        let init_t = open_and_verify_gze(&mut trunc_rdr, "secret-pass").expect("chunk 0 valid");
        let mut out_t = Vec::new();
        assert!(decrypt_stream_remainder(&mut trunc_rdr, &mut out_t, init_t).is_err());
    }
}
