/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use crate::cli::kube::secret_crypto;
use crate::{color, util};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GitAccountRecord {
    name: String,
    username: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    email: String,
    token_encrypted: String,
    #[serde(default)]
    updated_at: u64,
}

pub fn run_git_account(args: &[String]) {
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
        print_git_account_help();
        return;
    }

    match args[0].as_str() {
        "ls" | "list" => exec_ls(),
        "add" => exec_add(&args[1..]),
        "edit" => run_git_edit(&args[1..]),
        "rm" | "remove" | "delete" => exec_rm(&args[1..]),
        unknown => {
            eprintln!("{}", color::bold_red(&format!("Unknown git-account subcommand: {}", unknown)));
            print_git_account_help();
            std::process::exit(1);
        }
    }
}

pub fn run_git_edit(args: &[String]) {
    let mut target_name: Option<String> = None;
    for arg in args {
        if arg == "-h" || arg == "--help" {
            print_git_edit_help();
            return;
        } else if target_name.is_none() {
            target_name = Some(arg.clone());
        }
    }

    let accounts = load_all_accounts();
    if accounts.is_empty() {
        eprintln!("{}", color::yellow("No git accounts found. Run 'sq git-account add' first."));
        std::process::exit(1);
    }

    let existing = if let Some(ref name) = target_name {
        match accounts.iter().find(|a| a.name == *name) {
            Some(acc) => acc.clone(),
            None => {
                eprintln!("{}", color::bold_red(&format!("Git account '{}' not found in ~/.squirrel/git-account", name)));
                std::process::exit(1);
            }
        }
    } else {
        match select_account(&accounts, "git-edit: ") {
            Some(acc) => acc,
            None => return,
        }
    };

    println!("{} {}", color::bold_green("editing account:"), color::cyan(&existing.name));

    let username = match prompt_text_with_default("username", &existing.username) {
        Some(v) => v,
        None => return,
    };

    let display_name = match prompt_optional_text_with_default("display name (optional, for git config user.name)", &existing.display_name)
    {
        Some(v) => v,
        None => return,
    };

    let email = match prompt_optional_text_with_default("email (optional, for git config user.email)", &existing.email) {
        Some(v) => v,
        None => return,
    };

    let new_token = match secret_crypto::read_password("new personal access token (leave empty to keep current): ") {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error: {}", e)));
            std::process::exit(1);
        }
    };

    let plain_token = if new_token.trim().is_empty() {
        println!("{}", color::gray("keeping existing token — enter current encryption key to re-encrypt"));
        decrypt_account_token(&existing)
    } else {
        new_token.trim().to_string()
    };

    let enc_key = match prompt_new_encryption_key() {
        Some(k) => k,
        None => return,
    };

    let token_encrypted = match secret_crypto::encrypt_text(&plain_token, &enc_key) {
        Ok(enc) => enc.trim().to_string(),
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Encryption failed: {}", e)));
            std::process::exit(1);
        }
    };

    let updated =
        GitAccountRecord { name: existing.name.clone(), username, display_name, email, token_encrypted, updated_at: current_timestamp() };

    if let Err(e) = save_account(&updated) {
        eprintln!("{}", color::bold_red(&e));
        std::process::exit(1);
    }

    println!("{} {} ({})", color::bold_green("✓ updated git account:"), color::cyan(&updated.name), color::gray(&updated.username));
}

pub fn run_git_clone(args: &[String]) {
    let mut positional: Vec<String> = Vec::new();
    let mut account_flag: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "-h" || arg == "--help" {
            print_git_clone_help();
            return;
        } else if (arg == "-a" || arg == "--account") && i + 1 < args.len() {
            account_flag = Some(args[i + 1].clone());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--account=") {
            account_flag = Some(val.to_string());
            i += 1;
        } else {
            positional.push(arg.clone());
            i += 1;
        }
    }

    let Some(repo_url) = positional.first().cloned() else {
        eprintln!("{}", color::bold_red("Error: repository URL is required"));
        print_git_clone_help();
        std::process::exit(1);
    };

    let clean_url = strip_url_credentials(&repo_url);
    if !clean_url.starts_with("https://") && !clean_url.starts_with("http://") {
        eprintln!("{}", color::bold_red("Error: sq git-clone expects an HTTP(S) repository URL (e.g. https://github.com/user/repo.git)"));
        std::process::exit(1);
    }

    let accounts = load_all_accounts();
    if accounts.is_empty() {
        eprintln!("{}", color::yellow("No git accounts found. Run 'sq git-account add' first."));
        std::process::exit(1);
    }

    let account = if let Some(ref name) = account_flag {
        match accounts.iter().find(|a| a.name == *name) {
            Some(a) => a.clone(),
            None => {
                eprintln!("{}", color::bold_red(&format!("Git account '{}' not found", name)));
                std::process::exit(1);
            }
        }
    } else {
        match select_account(&accounts, "git-clone account: ") {
            Some(a) => a,
            None => return,
        }
    };

    println!("{} {} ({})", color::bold_green("selected account:"), color::cyan(&account.name), color::gray(&account.username));

    let token = decrypt_account_token(&account);
    let auth_url = match inject_url_credentials(&clean_url, &account.username, &token) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error building authenticated URL: {}", e)));
            std::process::exit(1);
        }
    };

    let extra_args = &positional[1..];
    let explicit_dir = extra_args.iter().find(|a| !a.starts_with('-')).map(|s| s.as_str());
    let target_dir = infer_clone_dir(&clean_url, explicit_dir);

    println!("{} {}", color::bold_green("cloning:"), color::cyan(&clean_url));

    let mut cmd = Command::new("git");
    cmd.arg("clone").arg(&auth_url);
    for a in extra_args {
        cmd.arg(a);
    }
    cmd.stdin(Stdio::inherit()).stdout(Stdio::piped()).stderr(Stdio::piped());

    let output = match cmd.output() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error executing git clone: {}", e)));
            std::process::exit(1);
        }
    };

    let stdout_s = redact_secret(&String::from_utf8_lossy(&output.stdout), &token);
    let stderr_s = redact_secret(&String::from_utf8_lossy(&output.stderr), &token);

    if !stdout_s.trim().is_empty() {
        println!("{}", stdout_s.trim());
    }
    if !output.status.success() {
        if !stderr_s.trim().is_empty() {
            eprintln!("{}", color::red(stderr_s.trim()));
        }
        std::process::exit(output.status.code().unwrap_or(1));
    }
    if !stderr_s.trim().is_empty() {
        println!("{}", color::gray(stderr_s.trim()));
    }

    if let Some(dir) = target_dir
        && Path::new(&dir).is_dir()
    {
        let _ = Command::new("git").args(["-C", &dir, "config", "--local", "squirrel.account", &account.name]).output();
        if !account.display_name.is_empty() {
            let _ = Command::new("git").args(["-C", &dir, "config", "--local", "user.name", &account.display_name]).output();
        }
        if !account.email.is_empty() {
            let _ = Command::new("git").args(["-C", &dir, "config", "--local", "user.email", &account.email]).output();
        }
    }

    println!("{} {} (account: {})", color::bold_green("✓ cloned repository:"), color::cyan(&clean_url), color::yellow(&account.name));
}

pub fn run_git_resolve(args: &[String]) {
    let mut remote_name = "origin".to_string();
    let mut force_choose = false;
    let mut account_flag: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "-h" || arg == "--help" {
            print_git_resolve_help();
            return;
        } else if arg == "-c" || arg == "--choose" {
            force_choose = true;
            i += 1;
        } else if (arg == "-r" || arg == "--remote") && i + 1 < args.len() {
            remote_name = args[i + 1].clone();
            i += 2;
        } else if (arg == "-a" || arg == "--account") && i + 1 < args.len() {
            account_flag = Some(args[i + 1].clone());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--account=") {
            account_flag = Some(val.to_string());
            i += 1;
        } else if !arg.starts_with('-') && account_flag.is_none() {
            account_flag = Some(arg.clone());
            i += 1;
        } else {
            i += 1;
        }
    }

    ensure_git_repo();

    let url_out = Command::new("git").args(["remote", "get-url", &remote_name]).output();
    let current_url = match url_out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        Ok(o) => {
            eprintln!(
                "{}",
                color::bold_red(&format!("Error reading remote '{}': {}", remote_name, String::from_utf8_lossy(&o.stderr).trim()))
            );
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error running git: {}", e)));
            std::process::exit(1);
        }
    };

    let clean_url = strip_url_credentials(&current_url);
    if !clean_url.starts_with("https://") && !clean_url.starts_with("http://") {
        eprintln!(
            "{}",
            color::bold_red(&format!(
                "Error: remote '{}' is not an HTTP(S) URL ({}); PAT resolution only applies to HTTP(S) remotes.",
                remote_name, clean_url
            ))
        );
        std::process::exit(1);
    }

    let accounts = load_all_accounts();
    if accounts.is_empty() {
        eprintln!("{}", color::yellow("No git accounts found. Run 'sq git-account add' first."));
        std::process::exit(1);
    }

    let saved_account_name = Command::new("git")
        .args(["config", "--local", "--get", "squirrel.account"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());

    let account = if let Some(ref name) = account_flag {
        match accounts.iter().find(|a| a.name == *name) {
            Some(a) => a.clone(),
            None => {
                eprintln!("{}", color::bold_red(&format!("Git account '{}' not found", name)));
                std::process::exit(1);
            }
        }
    } else if !force_choose
        && let Some(ref saved) = saved_account_name
        && let Some(a) = accounts.iter().find(|acc| acc.name == *saved)
    {
        println!("{} {} {}", color::bold_green("detected account:"), color::cyan(&a.name), color::gray("(use -c to choose another)"));
        a.clone()
    } else {
        match select_account(&accounts, "git-resolve account: ") {
            Some(a) => a,
            None => return,
        }
    };

    let token = decrypt_account_token(&account);
    let auth_url = match inject_url_credentials(&clean_url, &account.username, &token) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error building authenticated URL: {}", e)));
            std::process::exit(1);
        }
    };

    let set_out = Command::new("git").args(["remote", "set-url", &remote_name, &auth_url]).output();
    match set_out {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            let err = redact_secret(&String::from_utf8_lossy(&o.stderr), &token);
            eprintln!("{}", color::bold_red(&format!("Failed to update remote URL: {}", err.trim())));
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error executing git: {}", e)));
            std::process::exit(1);
        }
    }

    let _ = Command::new("git").args(["config", "--local", "squirrel.account", &account.name]).output();
    if !account.display_name.is_empty() {
        let _ = Command::new("git").args(["config", "--local", "user.name", &account.display_name]).output();
    }
    if !account.email.is_empty() {
        let _ = Command::new("git").args(["config", "--local", "user.email", &account.email]).output();
    }

    println!("{} {} -> {}", color::green("✓ updated remote credentials:"), color::cyan(&remote_name), color::gray(&clean_url));
    println!("{}", color::gray("verifying remote access..."));

    let verify = Command::new("git").args(["ls-remote", "--heads", &remote_name]).output();
    match verify {
        Ok(o) if o.status.success() => {
            println!("{} {}", color::bold_green("✓ token verified successfully for"), color::cyan(&account.name));
        }
        Ok(o) => {
            let err = redact_secret(&String::from_utf8_lossy(&o.stderr), &token);
            eprintln!("{}", color::bold_red(&format!("✗ remote verification failed: {}", err.trim())));
            eprintln!("{}", color::yellow("Tip: run 'sq git-edit' to update the personal access token, then re-run 'sq git-resolve'."));
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("{}", color::red(&format!("Could not verify remote: {}", e)));
        }
    }
}

fn exec_ls() {
    let accounts = load_all_accounts();
    if accounts.is_empty() {
        println!("{}", color::yellow("No git accounts configured. Run 'sq git-account add' to add one."));
        return;
    }

    let headers = vec!["NAME", "USERNAME", "DISPLAY NAME", "EMAIL", "PATH"];
    let dir = accounts_dir();
    let items: Vec<Vec<String>> = accounts
        .iter()
        .map(|a| {
            let display_name = if a.display_name.is_empty() { "-".to_string() } else { a.display_name.clone() };
            let email = if a.email.is_empty() { "-".to_string() } else { a.email.clone() };
            let path_display = format!("~/.squirrel/git-account/{}", a.name);
            let _ = &dir;
            vec![a.name.clone(), a.username.clone(), display_name, email, path_display]
        })
        .collect();

    util::print(util::table_print(&headers, &items));
}

fn exec_add(args: &[String]) {
    if args.first().is_some_and(|a| a == "-h" || a == "--help") {
        print_git_account_help();
        return;
    }

    let username = match prompt_required_text("username: ") {
        Some(v) => v,
        None => return,
    };

    let token = match secret_crypto::read_password("personal access token: ") {
        Ok(t) => t.trim().to_string(),
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error: {}", e)));
            std::process::exit(1);
        }
    };
    if token.is_empty() {
        eprintln!("{}", color::bold_red("Error: personal access token cannot be empty"));
        std::process::exit(1);
    }

    let name = loop {
        let Some(raw) = prompt_required_text("token name (e.g. github-x): ") else {
            return;
        };
        if !is_valid_account_name(&raw) {
            eprintln!("{}", color::red("Invalid name. Use only letters, numbers, '-', '_', or '.'."));
            continue;
        }
        let target = accounts_dir().join(&raw);
        if target.exists() {
            eprintln!("{}", color::yellow(&format!("Account '{}' already exists. Use 'sq git-edit {}' to update it.", raw, raw)));
            continue;
        }
        break raw;
    };

    let display_name = match prompt_optional_text_with_default("display name (optional, for git config user.name)", "") {
        Some(v) => v,
        None => return,
    };

    let email = match prompt_optional_text_with_default("email (optional, for git config user.email)", "") {
        Some(v) => v,
        None => return,
    };

    let enc_key = match prompt_new_encryption_key() {
        Some(k) => k,
        None => return,
    };

    let token_encrypted = match secret_crypto::encrypt_text(&token, &enc_key) {
        Ok(enc) => enc.trim().to_string(),
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Encryption failed: {}", e)));
            std::process::exit(1);
        }
    };

    let record = GitAccountRecord { name: name.clone(), username, display_name, email, token_encrypted, updated_at: current_timestamp() };

    if let Err(e) = save_account(&record) {
        eprintln!("{}", color::bold_red(&e));
        std::process::exit(1);
    }

    println!("{} ~/.squirrel/git-account/{}", color::bold_green("✓ saved encrypted git account:"), color::cyan(&name));
}

fn exec_rm(args: &[String]) {
    let accounts = load_all_accounts();
    if accounts.is_empty() {
        println!("{}", color::yellow("No git accounts found."));
        return;
    }

    let target = if let Some(name) = args.first() {
        match accounts.iter().find(|a| a.name == *name) {
            Some(a) => a.clone(),
            None => {
                eprintln!("{}", color::bold_red(&format!("Git account '{}' not found", name)));
                std::process::exit(1);
            }
        }
    } else {
        match select_account(&accounts, "remove git account: ") {
            Some(a) => a,
            None => return,
        }
    };

    print!("remove git account '{}' ({})? [y/N]: ", color::cyan(&target.name), target.username);
    let _ = io::stdout().flush();
    let mut input = String::new();
    if io::stdin().read_line(&mut input).is_err() {
        return;
    }
    let ans = input.trim().to_lowercase();
    if ans != "y" && ans != "yes" {
        println!("{}", color::yellow("cancelled"));
        return;
    }

    let path = accounts_dir().join(&target.name);
    if let Err(e) = fs::remove_file(&path) {
        eprintln!("{}", color::bold_red(&format!("Failed to delete {}: {}", path.display(), e)));
        std::process::exit(1);
    }

    println!("{} {}", color::green("✓ removed git account:"), color::cyan(&target.name));
}

fn accounts_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    PathBuf::from(home).join(".squirrel").join("git-account")
}

fn ensure_accounts_dir() -> Result<PathBuf, String> {
    let dir = accounts_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("Failed to create {}: {}", dir.display(), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

fn save_account(record: &GitAccountRecord) -> Result<(), String> {
    let dir = ensure_accounts_dir()?;
    let path = dir.join(&record.name);
    let mut json = serde_json::to_string_pretty(record).map_err(|e| format!("Failed to serialize account: {}", e))?;
    json.push('\n');
    fs::write(&path, json).map_err(|e| format!("Failed to write {}: {}", path.display(), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn load_all_accounts() -> Vec<GitAccountRecord> {
    let dir = accounts_dir();
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };

    let mut accounts = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if fname.starts_with('.') || !path.is_file() {
            continue;
        }
        if let Ok(content) = fs::read_to_string(&path)
            && let Ok(mut rec) = serde_json::from_str::<GitAccountRecord>(&content)
        {
            if rec.name.is_empty() {
                rec.name = fname.to_string();
            }
            accounts.push(rec);
        }
    }

    accounts.sort_by_key(|a| a.name.to_lowercase());
    accounts
}

fn select_account(accounts: &[GitAccountRecord], prompt: &str) -> Option<GitAccountRecord> {
    let max_name = accounts.iter().map(|a| a.name.len()).max().unwrap_or(8);
    let mut fzf_input = String::new();
    for a in accounts {
        let pad = " ".repeat(max_name - a.name.len() + 3);
        let extra = if a.email.is_empty() { a.username.clone() } else { format!("{} <{}>", a.username, a.email) };
        fzf_input.push_str(&format!("{}\t\x1b[97m{}\x1b[0m{}{}\n", a.name, a.name, pad, color::gray(&extra)));
    }

    let mut cmd = Command::new("fzf");
    cmd.arg("--ansi")
        .arg("--no-sort")
        .arg("--layout=reverse")
        .arg("--height=~50%")
        .arg("--highlight-line")
        .arg(format!("--prompt={}", prompt))
        .arg("--delimiter=\t")
        .arg("--with-nth=2")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    if let Ok(mut child) = cmd.spawn() {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(fzf_input.as_bytes());
        }
        if let Ok(out) = child.wait_with_output() {
            if !out.status.success() {
                return None;
            }
            let sel = String::from_utf8_lossy(&out.stdout);
            let name = sel.trim_end_matches(['\r', '\n']).split('\t').next().unwrap_or("").trim();
            return accounts.iter().find(|a| a.name == name).cloned();
        }
    }

    // Fallback when fzf is not installed
    println!("{}", color::bold_green("git accounts:"));
    for (idx, a) in accounts.iter().enumerate() {
        println!("  [{}] {} ({})", idx + 1, color::cyan(&a.name), a.username);
    }
    loop {
        print!("select account [1-{}]: ", accounts.len());
        let _ = io::stdout().flush();
        let mut input = String::new();
        if io::stdin().read_line(&mut input).unwrap_or(0) == 0 {
            return None;
        }
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Ok(num) = trimmed.parse::<usize>()
            && num >= 1
            && num <= accounts.len()
        {
            return Some(accounts[num - 1].clone());
        }
        eprintln!("{}", color::red("Invalid selection."));
    }
}

fn decrypt_account_token(account: &GitAccountRecord) -> String {
    let prompt = format!("encryption key for {}: ", account.name);
    loop {
        let key = match secret_crypto::read_password(&prompt) {
            Ok(k) => k,
            Err(e) => {
                eprintln!("{}", color::bold_red(&format!("Error: {}", e)));
                std::process::exit(1);
            }
        };

        match secret_crypto::decrypt_text(&account.token_encrypted, &key) {
            Ok(token) => return token,
            Err(_) => {
                eprintln!("{}", color::red("Incorrect encryption key. Please try again (Ctrl+C to cancel)."));
            }
        }
    }
}

fn prompt_new_encryption_key() -> Option<String> {
    let key = match secret_crypto::read_password("encryption key: ") {
        Ok(k) => k,
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error: {}", e)));
            std::process::exit(1);
        }
    };
    if key.is_empty() {
        eprintln!("{}", color::bold_red("Error: encryption key cannot be empty"));
        std::process::exit(1);
    }

    let confirm = match secret_crypto::read_password("confirm encryption key: ") {
        Ok(k) => k,
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error: {}", e)));
            std::process::exit(1);
        }
    };
    if key != confirm {
        eprintln!("{}", color::bold_red("Error: encryption keys do not match"));
        std::process::exit(1);
    }

    Some(key)
}

fn prompt_required_text(prompt: &str) -> Option<String> {
    loop {
        print!("{}", prompt);
        let _ = io::stdout().flush();
        let mut buf = String::new();
        match io::stdin().read_line(&mut buf) {
            Ok(0) => return None,
            Ok(_) => {
                let trimmed = buf.trim().to_string();
                if !trimmed.is_empty() {
                    return Some(trimmed);
                }
                eprintln!("{}", color::red("Value cannot be empty."));
            }
            Err(_) => return None,
        }
    }
}

fn prompt_text_with_default(label: &str, default_val: &str) -> Option<String> {
    print!("{} [{}]: ", label, color::yellow(default_val));
    let _ = io::stdout().flush();
    let mut buf = String::new();
    match io::stdin().read_line(&mut buf) {
        Ok(0) => None,
        Ok(_) => {
            let trimmed = buf.trim();
            if trimmed.is_empty() { Some(default_val.to_string()) } else { Some(trimmed.to_string()) }
        }
        Err(_) => None,
    }
}

fn prompt_optional_text_with_default(label: &str, default_val: &str) -> Option<String> {
    if default_val.is_empty() {
        print!("{}: ", label);
    } else {
        print!("{} [{}]: ", label, color::yellow(default_val));
    }
    let _ = io::stdout().flush();
    let mut buf = String::new();
    match io::stdin().read_line(&mut buf) {
        Ok(0) => None,
        Ok(_) => {
            let trimmed = buf.trim();
            if trimmed.is_empty() { Some(default_val.to_string()) } else { Some(trimmed.to_string()) }
        }
        Err(_) => None,
    }
}

fn is_valid_account_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && !name.contains("..")
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

fn current_timestamp() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn ensure_git_repo() {
    let ok = Command::new("git")
        .args(["rev-parse", "--is-inside-work-tree"])
        .output()
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true");
    if !ok {
        eprintln!("{}", color::bold_red("Error: not inside a git repository"));
        std::process::exit(1);
    }
}

fn percent_encode_userinfo(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let is_unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if is_unreserved {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn strip_url_credentials(url: &str) -> String {
    let trimmed = url.trim();
    if let Some(scheme_idx) = trimmed.find("://") {
        let after_scheme = &trimmed[scheme_idx + 3..];
        let path_start = after_scheme.find('/').unwrap_or(after_scheme.len());
        let authority = &after_scheme[..path_start];
        if let Some(at_idx) = authority.rfind('@') {
            return format!("{}{}", &trimmed[..scheme_idx + 3], &after_scheme[at_idx + 1..]);
        }
    }
    trimmed.to_string()
}

fn inject_url_credentials(clean_url: &str, username: &str, token: &str) -> Result<String, String> {
    let Some(scheme_idx) = clean_url.find("://") else {
        return Err("URL must include scheme (e.g. https://)".to_string());
    };
    let scheme = &clean_url[..scheme_idx + 3];
    let rest = &clean_url[scheme_idx + 3..];
    let enc_user = percent_encode_userinfo(username);
    let enc_token = percent_encode_userinfo(token);
    Ok(format!("{}{}:{}@{}", scheme, enc_user, enc_token, rest))
}

fn redact_secret(text: &str, token: &str) -> String {
    if token.is_empty() {
        return text.to_string();
    }
    let encoded = percent_encode_userinfo(token);
    text.replace(token, "***").replace(&encoded, "***")
}

fn infer_clone_dir(clean_url: &str, explicit_dir: Option<&str>) -> Option<String> {
    if let Some(d) = explicit_dir {
        return Some(d.to_string());
    }
    let trimmed = clean_url.trim_end_matches('/');
    let last = trimmed.rsplit('/').next()?;
    let dir = last.strip_suffix(".git").unwrap_or(last);
    if dir.is_empty() { None } else { Some(dir.to_string()) }
}

fn print_git_account_help() {
    let commands = color::bold_green("commands:");
    util::print(format!(
        r#"
info : manage encrypted git personal access tokens in ~/.squirrel/git-account
usage: sq git-account <command>

{commands}
  ls        list stored git accounts
  add       add a new encrypted git account (username, PAT, name, encryption key)
  edit      edit an existing git account (same as 'sq git-edit')
  rm        remove a stored git account"#
    ));
}

fn print_git_edit_help() {
    let arguments = color::bold_green("arguments:");
    util::print(format!(
        r#"
info : edit username, email, or personal access token for a stored git account
usage: sq git-edit [account-name]

{arguments}
  account-name   optional account name (default: interactive fzf selector)"#
    ));
}

fn print_git_clone_help() {
    let arguments = color::bold_green("arguments:");
    let options = color::bold_green("options:");
    util::print(format!(
        r#"
info : clone an HTTP(S) git repository using a stored encrypted personal access token
usage: sq git-clone <url> [directory] [options]

{arguments}
  url             HTTP(S) repository URL (e.g. https://github.com/user/repo.git)
  directory       optional target directory name

{options}
  -a, --account   [+name] use specific stored account directly without fzf
  -h, --help      show this help message"#
    ));
}

fn print_git_resolve_help() {
    let options = color::bold_green("options:");
    util::print(format!(
        r#"
info : refresh an expired personal access token on the current git repository
usage: sq git-resolve [account-name] [options]

{options}
  -a, --account   [+name] use specific stored account
  -c, --choose    force interactive fzf account picker even if repo has a saved account
  -r, --remote    [+name] target git remote name (default: origin)
  -h, --help      show this help message"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_url_credentials_and_encoding() {
        let clean = strip_url_credentials("https://olduser:old_pat@github.com/org/repo.git");
        assert_eq!(clean, "https://github.com/org/repo.git");

        let authed = inject_url_credentials(&clean, "andy@work", "ghp_123+456/789").unwrap();
        assert_eq!(authed, "https://andy%40work:ghp_123%2B456%2F789@github.com/org/repo.git");

        let redacted = redact_secret(&format!("fatal: could not read from {}", authed), "ghp_123+456/789");
        assert!(!redacted.contains("ghp_123"));
        assert!(redacted.contains("***"));
    }

    #[test]
    fn test_infer_clone_dir() {
        assert_eq!(infer_clone_dir("https://github.com/andypangaribuan/squirrel.git", None), Some("squirrel".to_string()));
        assert_eq!(infer_clone_dir("https://github.com/andypangaribuan/squirrel/", None), Some("squirrel".to_string()));
        assert_eq!(infer_clone_dir("https://github.com/andypangaribuan/squirrel.git", Some("my-dir")), Some("my-dir".to_string()));
    }

    #[test]
    fn test_is_valid_account_name() {
        assert!(is_valid_account_name("github-x"));
        assert!(is_valid_account_name("gitlab_work.01"));
        assert!(!is_valid_account_name(""));
        assert!(!is_valid_account_name(".hidden"));
        assert!(!is_valid_account_name("../escape"));
        assert!(!is_valid_account_name("bad/name"));
    }
}
