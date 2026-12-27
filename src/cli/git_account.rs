/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use crate::cli::git::reject_argument;
use crate::cli::kube::secret_crypto;
use crate::{color, util};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, DirBuilder};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

mod verify;

/// The token stays in memory until it was not used for an hour (git counts from the last use, not from the first)
const CREDENTIAL_CACHE_TIMEOUT_SECS: u64 = 3600;
const MAX_KEY_ATTEMPTS: usize = 3;
/// `git config` value pattern (extended regex) matching the unscoped `credential.helper` values that older
/// sq versions wrote: the empty reset entry, the sq-owned credential-cache socket, and the sq helper itself.
const LEGACY_SQ_HELPER_VALUE_PATTERN: &str = r"^$|git account _credential|git-account/\.cache/|/sq-gc";

pub struct UnlockedGitAccount {
    pub name: String,
    pub username: String,
    pub token: String,
}

impl Drop for UnlockedGitAccount {
    fn drop(&mut self) {
        secret_crypto::zeroize_string(&mut self.token);
    }
}

pub fn select_and_unlock_account(
    account_flag: Option<&str>,
    force_choose: bool,
    prompt_label: &str,
    target_desc: &str,
) -> Option<UnlockedGitAccount> {
    if let Err(e) = accounts_dir() {
        eprintln!("{}", color::bold_red(&e));
        std::process::exit(1);
    }

    let accounts = load_all_accounts();
    if accounts.is_empty() {
        eprintln!("{}", color::yellow("No git accounts found. Run 'sq git account add' first."));
        std::process::exit(1);
    }

    let saved_account_name = if account_flag.is_none() && !force_choose {
        Command::new("git")
            .args(["config", "--local", "--get", "squirrel.account"])
            .stdin(Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    let account = if let Some(name) = account_flag {
        match accounts.iter().find(|a| a.name == name) {
            Some(a) => a.clone(),
            None => {
                eprintln!("{}", color::bold_red(&format!("Git account '{}' not found in ~/.squirrel/git-account", name)));
                std::process::exit(1);
            }
        }
    } else if let Some(ref saved) = saved_account_name
        && let Some(a) = accounts.iter().find(|acc| acc.name == *saved)
    {
        println!("{} {} {}", color::bold_green("detected account:"), color::cyan(&a.name), color::gray("(use -c to choose another)"));
        a.clone()
    } else {
        select_account(&accounts, prompt_label)?
    };

    if let Err(e) = validate_credential_value("username", &account.username) {
        eprintln!("{}", color::bold_red(&e));
        std::process::exit(1);
    }

    let mut token = match decrypt_account_token_on_tty(&account, target_desc) {
        Some(t) => t,
        None => std::process::exit(1),
    };

    if let Err(e) = validate_credential_value("personal access token", &token) {
        secret_crypto::zeroize_string(&mut token);
        eprintln!("{}", color::bold_red(&e));
        std::process::exit(1);
    }

    Some(UnlockedGitAccount { name: account.name, username: account.username, token })
}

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

#[derive(Debug, PartialEq, Eq)]
struct ParsedCloneArgs {
    url: String,
    account_flag: Option<String>,
    git_args: Vec<String>,
    explicit_dir: Option<String>,
    is_bare: bool,
}

const ACCOUNT_MENU_ITEMS: &[(&str, &str)] = &[
    ("ls", "list stored git accounts"),
    ("add", "add a new encrypted git account (username, PAT, name, key)"),
    ("edit", "edit username, display name, email, or PAT of an account"),
    ("rm", "remove a stored git account"),
    ("lock", "clear cached PAT(s) from the RAM cache"),
];

pub fn run_git_account(args: &[String]) {
    if args.is_empty() {
        run_git_account_interactive();
        return;
    }

    if args[0] == "_filter" {
        let query = args.get(1..).map(|s| s.join(" ")).unwrap_or_default();
        print!("{}", render_interactive_account_menu(&query));
        return;
    }

    dispatch_git_account(args[0].as_str(), &args[1..]);
}

fn dispatch_git_account(cmd: &str, args: &[String]) {
    match cmd {
        "_credential" => exec_credential_helper(args),
        "ls" | "list" => exec_ls(args),
        "add" => exec_add(args),
        "edit" => run_git_edit(args),
        "rm" | "remove" | "delete" => exec_rm(args),
        "lock" => exec_lock(args),
        "-h" | "--help" | "help" => print_git_account_help(),
        unknown => {
            eprintln!("{}", color::bold_red(&format!("Unknown git account subcommand: {}", unknown)));
            print_git_account_help();
            std::process::exit(1);
        }
    }
}

fn run_git_account_interactive() {
    let initial_output = render_interactive_account_menu("");
    let exe_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("sq"));

    let mut cmd = Command::new("fzf");
    cmd.env("SHELL", "/bin/sh")
        .env("SQ_BIN", &exe_path)
        .arg("--ansi")
        .arg("--disabled")
        .arg("--no-sort")
        .arg("--layout=reverse")
        .arg(format!("--height={}", crate::cli::menu::HEIGHT))
        .arg("--highlight-line")
        .arg("--prompt=git account: ")
        .arg("--delimiter=\t")
        .arg("--with-nth=2")
        .arg("--bind")
        .arg("change:reload:\"$SQ_BIN\" git account _filter {q}")
        .arg("--bind")
        .arg("load:pos(2)")
        .arg("--bind")
        .arg("down:down+transform:case {1} in S) echo down+down ;; H) echo down ;; esac")
        .arg("--bind")
        .arg("ctrl-n:down+transform:case {1} in S) echo down+down ;; H) echo down ;; esac")
        .arg("--bind")
        .arg("ctrl-j:down+transform:case {1} in S) echo down+down ;; H) echo down ;; esac")
        .arg("--bind")
        .arg("up:up+transform:case {1} in H) [ \"${FZF_POS:-0}\" -eq 1 ] && echo down || echo up+up ;; S) echo up ;; esac")
        .arg("--bind")
        .arg("ctrl-p:up+transform:case {1} in H) [ \"${FZF_POS:-0}\" -eq 1 ] && echo down || echo up+up ;; S) echo up ;; esac")
        .arg("--bind")
        .arg("ctrl-k:up+transform:case {1} in H) [ \"${FZF_POS:-0}\" -eq 1 ] && echo down || echo up+up ;; S) echo up ;; esac")
        .arg("--bind")
        .arg("enter:transform:[ {1} = I ] && echo accept")
        .arg("--bind")
        .arg("double-click:transform:[ {1} = I ] && echo accept")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            print_git_account_help();
            return;
        }
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error spawning fzf: {}", e)));
            std::process::exit(1);
        }
    };

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(initial_output.as_bytes());
    }

    let output = match child.wait_with_output() {
        Ok(out) => out,
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error running fzf: {}", e)));
            std::process::exit(1);
        }
    };

    if !output.status.success() {
        return;
    }

    let stdout_str = String::from_utf8_lossy(&output.stdout);
    let selected_line = stdout_str.trim_end_matches(['\r', '\n']);
    let mut parts = selected_line.split('\t');
    let kind = parts.next().unwrap_or("");
    let _display = parts.next();
    let selected_cmd = parts.next().unwrap_or("").trim();

    if kind == "I" && !selected_cmd.is_empty() {
        dispatch_git_account(selected_cmd, &[]);
    }
}

fn fuzzy_match(hay: &str, needle: &str) -> bool {
    if needle.is_empty() || hay.contains(needle) {
        return true;
    }
    let mut hay_chars = hay.chars();
    for nc in needle.chars() {
        if !hay_chars.any(|hc| hc == nc) {
            return false;
        }
    }
    true
}

fn render_interactive_account_menu(query: &str) -> String {
    let q_lower = query.to_lowercase();
    let terms: Vec<&str> = q_lower.split_whitespace().collect();
    let max_len = ACCOUNT_MENU_ITEMS.iter().map(|(name, _)| name.len()).max().unwrap_or(4);

    let matched: Vec<(&str, &str)> = ACCOUNT_MENU_ITEMS
        .iter()
        .copied()
        .filter(|(name, desc)| {
            let hay = format!("git account {}", name).to_lowercase();
            let desc_lower = desc.to_lowercase();
            terms.iter().all(|t| fuzzy_match(&hay, t) || desc_lower.contains(t))
        })
        .collect();

    if matched.is_empty() {
        return String::new();
    }

    let mut out = format!("H\t\x1b[1;96mgit account\x1b[0m \x1b[90m({})\x1b[0m\t\n", matched.len());
    for (name, desc) in matched {
        let pad = " ".repeat(max_len - name.len() + 3);
        out.push_str(&format!("I\t  \x1b[97m{}\x1b[0m{}\x1b[37m{}\x1b[0m\t{}\n", name, pad, desc, name));
    }
    out
}

pub fn run_git_edit(args: &[String]) {
    let mut target_name: Option<String> = None;
    for arg in args {
        if arg == "-h" || arg == "--help" {
            print_git_edit_help();
            return;
        } else if arg.starts_with('-') || target_name.is_some() {
            reject_argument(arg, print_git_edit_help);
        } else {
            target_name = Some(arg.clone());
        }
    }

    let accounts = load_all_accounts();
    if accounts.is_empty() {
        eprintln!("{}", color::yellow("No git accounts found. Run 'sq git account add' first."));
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
        match select_account(&accounts, "git edit: ") {
            Some(acc) => acc,
            None => return,
        }
    };

    println!("{} {}", color::bold_green("editing account:"), color::cyan(&existing.name));

    let username = match prompt_text_with_default("username", &existing.username) {
        Some(v) => v,
        None => return,
    };
    if let Err(e) = validate_credential_value("username", &username) {
        eprintln!("{}", color::bold_red(&e));
        std::process::exit(1);
    }

    let display_name = match prompt_optional_text_with_default("display name (optional, for git config user.name)", &existing.display_name)
    {
        Some(v) => v,
        None => return,
    };
    if let Err(e) = validate_no_control_chars("display name", &display_name) {
        eprintln!("{}", color::bold_red(&e));
        std::process::exit(1);
    }

    let email = match prompt_optional_text_with_default("email (optional, for git config user.email)", &existing.email) {
        Some(v) => v,
        None => return,
    };
    if let Err(e) = validate_no_control_chars("email", &email) {
        eprintln!("{}", color::bold_red(&e));
        std::process::exit(1);
    }

    let mut new_token = match secret_crypto::read_password("new personal access token (leave empty to keep current): ") {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error: {}", e)));
            std::process::exit(1);
        }
    };

    let mut plain_token = if new_token.trim().is_empty() {
        secret_crypto::zeroize_string(&mut new_token);
        println!("{}", color::gray("keeping existing token — enter current encryption key to re-encrypt"));
        decrypt_account_token(&existing)
    } else {
        let trimmed = new_token.trim().to_string();
        secret_crypto::zeroize_string(&mut new_token);
        trimmed
    };

    if let Err(e) = validate_credential_value("personal access token", &plain_token) {
        secret_crypto::zeroize_string(&mut plain_token);
        eprintln!("{}", color::bold_red(&e));
        std::process::exit(1);
    }

    let mut enc_key = match prompt_new_encryption_key() {
        Some(k) => k,
        None => {
            secret_crypto::zeroize_string(&mut plain_token);
            return;
        }
    };

    let enc_res = secret_crypto::encrypt_text(&plain_token, &enc_key);
    secret_crypto::zeroize_string(&mut plain_token);
    secret_crypto::zeroize_string(&mut enc_key);

    let token_encrypted = match enc_res {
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

    // Evict any cached old token in RAM for this account immediately
    evict_account_cache(&updated.name);

    println!("{} {} ({})", color::bold_green("✓ updated git account:"), color::cyan(&updated.name), color::gray(&updated.username));
}

pub fn run_git_clone(args: &[String]) {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_git_clone_help();
        return;
    }

    let parsed = if args.is_empty() {
        let Some(url) = prompt_required_text("repository URL: ") else {
            return;
        };
        let dir_opt = match prompt_optional_text_with_default("target directory (optional)", "") {
            Some(d) if !d.is_empty() => Some(d),
            Some(_) => None,
            None => return,
        };
        ParsedCloneArgs { url, account_flag: None, git_args: Vec::new(), explicit_dir: dir_opt, is_bare: false }
    } else {
        match parse_git_clone_args(args) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("{}", color::bold_red(&format!("Error: {}", e)));
                print_git_clone_help();
                std::process::exit(1);
            }
        }
    };

    let clean_url = clean_remote_url(&parsed.url);
    let Some((protocol, host, _path)) = parse_http_url_parts(&clean_url) else {
        eprintln!("{}", color::bold_red("Error: sq git clone expects an HTTP(S) repository URL (e.g. https://github.com/user/repo.git)"));
        std::process::exit(1);
    };

    if protocol == "http" {
        eprintln!("{}", color::yellow("⚠ warning: cloning over plaintext http:// will transmit your PAT unencrypted on the network."));
    }

    let accounts = load_all_accounts();
    if accounts.is_empty() {
        eprintln!("{}", color::yellow("No git accounts found. Run 'sq git account add' first."));
        std::process::exit(1);
    }

    let account = if let Some(ref name) = parsed.account_flag {
        match accounts.iter().find(|a| a.name == *name) {
            Some(a) => a.clone(),
            None => {
                eprintln!("{}", color::bold_red(&format!("Git account '{}' not found", name)));
                std::process::exit(1);
            }
        }
    } else {
        match select_account(&accounts, "git clone account: ") {
            Some(a) => a,
            None => return,
        }
    };

    println!("{} {} ({})", color::bold_green("selected account:"), color::cyan(&account.name), color::gray(&account.username));

    let mut token = decrypt_account_token(&account);
    let sock = match cache_socket_path(&account.name) {
        Ok(p) => p,
        Err(e) => {
            secret_crypto::zeroize_string(&mut token);
            eprintln!("{}", color::bold_red(&e));
            std::process::exit(1);
        }
    };

    if let Err(e) = prime_ram_cache(&sock, &protocol, &host, &account.username, &token) {
        secret_crypto::zeroize_string(&mut token);
        eprintln!("{}", color::bold_red(&format!("Failed to initialize RAM credential cache: {}", e)));
        std::process::exit(1);
    }

    let target_dir = infer_clone_dir(&clean_url, parsed.explicit_dir.as_deref(), parsed.is_bare);
    let target_existed_before = target_dir.as_deref().is_some_and(|d| Path::new(d).exists());

    let scope = credential_scope(&protocol, &host);
    let cache_helper = format_cache_helper_spec(&sock);

    println!("{} {}", color::bold_green("cloning:"), color::cyan(&clean_url));

    let mut cmd = Command::new("git");
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("LC_ALL", "C")
        .args([
            "-c",
            &format!("credential.{}.useHttpPath=false", scope),
            "-c",
            &format!("credential.{}.helper=", scope),
            "-c",
            &format!("credential.{}.helper={}", scope, cache_helper),
            "clone",
        ])
        .args(&parsed.git_args)
        .arg("--")
        .arg(&clean_url);
    if let Some(ref dir) = parsed.explicit_dir {
        cmd.arg(dir);
    }
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());

    let output = match cmd.output() {
        Ok(o) => o,
        Err(e) => {
            secret_crypto::zeroize_string(&mut token);
            eprintln!("{}", color::bold_red(&format!("Error executing git clone: {}", e)));
            std::process::exit(1);
        }
    };

    let stdout_s = redact_secret(&String::from_utf8_lossy(&output.stdout), &token);
    let stderr_s = redact_secret(&String::from_utf8_lossy(&output.stderr), &token);
    secret_crypto::zeroize_string(&mut token);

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

    match target_dir {
        Some(ref dir) if is_cloned_git_dir(dir, parsed.is_bare) && (!target_existed_before || parsed.explicit_dir.is_some()) => {
            if let Err(e) = configure_repo_auth(Some(dir), &account, &sock, &protocol, &host) {
                eprintln!("{}", color::yellow(&format!("⚠ cloned, but failed to write repo credential helper config: {}", e)));
            }
        }
        _ => {
            eprintln!(
                "{}",
                color::yellow("⚠ cloned, but could not determine target repository directory; cd into it and run 'sq git resolve'.")
            );
        }
    }

    println!(
        "{} {} {}",
        color::bold_green("✓ cloned repository:"),
        color::cyan(&clean_url),
        color::gray(&format!("(account: {}, token stays in RAM until 1h after its last use, zero PAT in .git/config)", account.name))
    );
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
        } else if arg == "-r" || arg == "--remote" {
            if i + 1 >= args.len() {
                eprintln!("{}", color::bold_red("Error: --remote requires a remote name"));
                std::process::exit(1);
            }
            remote_name = args[i + 1].clone();
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--remote=") {
            remote_name = val.to_string();
            i += 1;
        } else if arg == "-a" || arg == "--account" {
            if i + 1 >= args.len() {
                eprintln!("{}", color::bold_red("Error: --account requires an account name"));
                std::process::exit(1);
            }
            account_flag = Some(args[i + 1].clone());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--account=") {
            account_flag = Some(val.to_string());
            i += 1;
        } else if arg.starts_with('-') {
            eprintln!("{}", color::bold_red(&format!("Unknown option: {}", arg)));
            print_git_resolve_help();
            std::process::exit(1);
        } else if account_flag.is_none() {
            account_flag = Some(arg.clone());
            i += 1;
        } else {
            eprintln!("{}", color::bold_red(&format!("Unexpected extra argument: {}", arg)));
            std::process::exit(1);
        }
    }

    if remote_name.is_empty() || remote_name.starts_with('-') {
        eprintln!("{}", color::bold_red(&format!("Error: invalid remote name '{}'", remote_name)));
        std::process::exit(1);
    }

    ensure_git_repo();

    let url_out = Command::new("git").args(["remote", "get-url", "--", &remote_name]).output();
    let current_url = match url_out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        Ok(o) => {
            eprintln!(
                "{}",
                color::bold_red(&format!(
                    "Error reading remote '{}': {}",
                    remote_name,
                    redact_url_creds_in_text(&String::from_utf8_lossy(&o.stderr)).trim()
                ))
            );
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error running git: {}", e)));
            std::process::exit(1);
        }
    };

    let clean_url = clean_remote_url(&current_url);
    let Some((protocol, host, _path)) = parse_http_url_parts(&clean_url) else {
        eprintln!(
            "{}",
            color::bold_red(&format!(
                "Error: remote '{}' is not an HTTP(S) URL ({}); PAT resolution only applies to HTTP(S) remotes.",
                remote_name, clean_url
            ))
        );
        std::process::exit(1);
    };

    if protocol == "http" {
        eprintln!("{}", color::yellow("⚠ warning: remote uses plaintext http://; PAT will be sent unencrypted on the network."));
    }

    let accounts = load_all_accounts();
    if accounts.is_empty() {
        eprintln!("{}", color::yellow("No git accounts found. Run 'sq git account add' first."));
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
        match select_account(&accounts, "git resolve account: ") {
            Some(a) => a,
            None => return,
        }
    };

    // Decrypt BEFORE mutating .git/config so cancelling or bad key leaves the repo untouched
    let mut token = decrypt_account_token(&account);
    let sock = match cache_socket_path(&account.name) {
        Ok(p) => p,
        Err(e) => {
            secret_crypto::zeroize_string(&mut token);
            eprintln!("{}", color::bold_red(&e));
            std::process::exit(1);
        }
    };

    // Flush any stale RAM-cached token for this account and prime with the freshly decrypted token
    evict_account_cache(&account.name);
    if let Err(e) = prime_ram_cache(&sock, &protocol, &host, &account.username, &token) {
        secret_crypto::zeroize_string(&mut token);
        eprintln!("{}", color::bold_red(&format!("Failed to update RAM credential cache: {}", e)));
        std::process::exit(1);
    }

    println!("{}", color::gray("verifying remote access..."));

    let cache_helper = format_cache_helper_spec(&sock);
    let read = verify::ask(&clean_url, &cache_helper, verify::Service::Read);
    let is_rejected = |answer: &verify::Answer| matches!(answer, verify::Answer::Rejected(_));
    let mut is_expired = is_rejected(&read);
    let is_reachable = !matches!(read, verify::Answer::Failed { asked: false, .. });
    let verdict = verify::verdict(read, || {
        let push = test_push(&remote_name, &protocol, &host, &cache_helper);
        is_expired = matches!(&push, verify::Push::Tested(answer) if is_rejected(answer));
        push
    });
    let message = redact_secret(&verdict.message, &token);

    if verdict.state == verify::State::Useless {
        evict_account_cache(&account.name);
        secret_crypto::zeroize_string(&mut token);
        eprintln!("{}", color::bold_red(&format!("✗ remote verification failed for {}: {}", account.name, verdict.text)));
        print_indented(&message);
        if is_expired {
            eprintln!("{}", color::yellow("Tip: run 'sq git edit' to update the personal access token, then re-run 'sq git resolve'."));
        } else if is_reachable {
            let tip = "Tip: check which repositories the token may use, or choose another account with 'sq git resolve -c'.";
            eprintln!("{}", color::yellow(tip));
        }
        std::process::exit(1);
    }

    // Git throws a token out of the cache when the server refuses a push with it
    let primed = prime_ram_cache(&sock, &protocol, &host, &account.username, &token);
    secret_crypto::zeroize_string(&mut token);
    if let Err(e) = primed {
        eprintln!("{}", color::bold_red(&format!("Failed to update RAM credential cache: {}", e)));
        std::process::exit(1);
    }

    // Only now scrub any old plaintext credentials from fetch URL & pushurl(s) and configure repo auth
    if let Err(e) = scrub_remote_urls(&remote_name, &current_url, &clean_url) {
        eprintln!("{}", color::bold_red(&format!("Failed to scrub remote URLs: {}", e)));
        std::process::exit(1);
    }

    if let Err(e) = configure_repo_auth(None, &account, &sock, &protocol, &host) {
        eprintln!("{}", color::bold_red(&format!("Failed to configure repo credential helper: {}", e)));
        std::process::exit(1);
    }

    println!(
        "{} {} -> {}",
        color::green("✓ configured credential helper (RAM cache):"),
        color::cyan(&remote_name),
        color::gray(&clean_url)
    );
    let title = match verdict.state {
        verify::State::Verified => color::bold_green("✓ token verified for"),
        _ => color::yellow("⚠ token NOT verified for"),
    };
    let is_complete = verdict.state == verify::State::Verified && message.is_empty();
    let text = if is_complete { verdict.text } else { color::yellow(&verdict.text) };
    println!(
        "{} {}: {} {}",
        title,
        color::cyan(&account.name),
        text,
        color::gray("(in RAM until 1h after its last use, zero PAT in .git/config)")
    );
    print_indented(&message);
}

/// Tests the address `git push` uses for this remote; it can be another one than for reading.
fn test_push(remote_name: &str, protocol: &str, host: &str, cache_helper: &str) -> verify::Push {
    let urls = Command::new("git").args(["remote", "get-url", "--push", "--all", "--", remote_name]).output();
    let urls = urls.map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    let urls: Vec<String> = urls.lines().map(clean_remote_url).filter(|url| !url.is_empty()).collect();
    if urls.len() > 1 {
        println!("{}", color::gray(&format!("'{}' has {} addresses for pushing, only the first one is tested", remote_name, urls.len())));
    }
    let url = urls.into_iter().next().unwrap_or_default();
    match parse_http_url_parts(&url) {
        Some((p, h, _)) if (p.as_str(), h.as_str()) == (protocol, host) => {
            verify::Push::Tested(verify::ask(&url, cache_helper, verify::Service::Push))
        }
        _ => verify::Push::Elsewhere(url),
    }
}

/// Git's own message below a line of ours.
fn print_indented(message: &str) {
    for line in message.lines() {
        eprintln!("  {}", color::gray(line));
    }
}

fn scrub_remote_urls(remote_name: &str, current_url: &str, clean_url: &str) -> Result<(), String> {
    if current_url != clean_url {
        let out = Command::new("git")
            .args(["remote", "set-url", "--", remote_name, clean_url])
            .output()
            .map_err(|e| format!("Failed to run git remote set-url: {}", e))?;
        if !out.status.success() {
            return Err(redact_url_creds_in_text(&String::from_utf8_lossy(&out.stderr)).trim().to_string());
        }
    }

    // Also check and scrub any pushurl(s) configured on this remote
    let push_key = format!("remote.{}.pushurl", remote_name);
    if let Ok(out) = Command::new("git").args(["config", "--local", "--get-all", "--", &push_key]).output()
        && out.status.success()
    {
        let push_urls: Vec<String> =
            String::from_utf8_lossy(&out.stdout).lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
        if push_urls.iter().any(|u| clean_remote_url(u) != *u) {
            let _ = Command::new("git").args(["config", "--local", "--unset-all", "--", &push_key]).output();
            for u in &push_urls {
                let cleaned = clean_remote_url(u);
                let add_out = Command::new("git")
                    .args(["config", "--local", "--add", "--", &push_key, &cleaned])
                    .output()
                    .map_err(|e| format!("Failed to update pushurl: {}", e))?;
                if !add_out.status.success() {
                    return Err(redact_url_creds_in_text(&String::from_utf8_lossy(&add_out.stderr)).trim().to_string());
                }
            }
        }
    }

    Ok(())
}

// Invoked automatically by Git via `credential.<scope>.helper = !'<sq>' git-account _credential --account '<name>' --protocol '<p>' --host '<h>'`
fn exec_credential_helper(args: &[String]) {
    let mut account_name: Option<String> = None;
    let mut expected_protocol: Option<String> = None;
    let mut expected_host: Option<String> = None;
    let mut action: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if (arg == "--account" || arg == "-a") && i + 1 < args.len() {
            account_name = Some(args[i + 1].clone());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--account=") {
            account_name = Some(val.to_string());
            i += 1;
        } else if arg == "--protocol" && i + 1 < args.len() {
            expected_protocol = Some(args[i + 1].clone());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--protocol=") {
            expected_protocol = Some(val.to_string());
            i += 1;
        } else if arg == "--host" && i + 1 < args.len() {
            expected_host = Some(args[i + 1].clone());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--host=") {
            expected_host = Some(val.to_string());
            i += 1;
        } else {
            action = Some(arg.clone());
            i += 1;
        }
    }

    // Git calls helper with "get", "store", or "erase".
    // Only "get" supplies credentials; "store" and "erase" are handled by git-credential-cache.
    if action.as_deref() != Some("get") {
        return;
    }

    let mut stdin_buf = String::new();
    let _ = io::stdin().read_to_string(&mut stdin_buf);
    let (req_protocol, req_host) = parse_credential_stdin(&stdin_buf);

    // Strictly validate protocol and host to prevent cross-host or plaintext-HTTP PAT exfiltration
    let Some(req_proto) = req_protocol else {
        return;
    };
    let Some(req_h) = req_host else {
        return;
    };

    if let Some(ref exp_proto) = expected_protocol {
        if !req_proto.eq_ignore_ascii_case(exp_proto) {
            return;
        }
    } else if !req_proto.eq_ignore_ascii_case("https") {
        // Without an explicit --protocol binding, refuse to release PATs over non-HTTPS
        return;
    }

    if let Some(ref exp_host) = expected_host
        && !req_h.eq_ignore_ascii_case(exp_host)
    {
        return;
    }

    let resolved_name = account_name.or_else(|| {
        Command::new("git")
            .args(["config", "--local", "--get", "squirrel.account"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
    });

    let Some(name) = resolved_name else {
        std::process::exit(1);
    };

    let Some(account) = load_account_by_name(&name) else {
        secret_crypto::write_tty(&format!(
            "{}\n",
            color::bold_red(&format!("sq: git account '{}' not found in ~/.squirrel/git-account", name))
        ));
        std::process::exit(1);
    };

    if validate_credential_value("username", &account.username).is_err() {
        std::process::exit(1);
    }

    let target_desc = format!("{}://{}", req_proto.to_ascii_lowercase(), req_h);
    let Some(mut token) = decrypt_account_token_on_tty(&account, &target_desc) else {
        std::process::exit(1);
    };

    if validate_credential_value("token", &token).is_err() {
        secret_crypto::zeroize_string(&mut token);
        std::process::exit(1);
    }

    // Output strictly protocol lines on stdout for Git (never anything else!)
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "username={}", account.username);
    let _ = writeln!(out, "password={}", token);
    let _ = out.flush();
    secret_crypto::zeroize_string(&mut token);
}

fn parse_credential_stdin(stdin_buf: &str) -> (Option<String>, Option<String>) {
    let mut protocol: Option<String> = None;
    let mut host: Option<String> = None;
    for line in stdin_buf.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            match k {
                "protocol" if !v.is_empty() => protocol = Some(v.to_string()),
                "host" if !v.is_empty() => host = Some(v.to_string()),
                _ => {}
            }
        }
    }
    (protocol, host)
}

fn decrypt_account_token_on_tty(account: &GitAccountRecord, target_desc: &str) -> Option<String> {
    if let Err(e) = secret_crypto::validate_encrypted_envelope(&account.token_encrypted) {
        secret_crypto::write_tty(&format!(
            "{}\n",
            color::bold_red(&format!("sq: corrupted encrypted token for '{}': {}", account.name, e))
        ));
        return None;
    }

    let prompt = format!("encryption key for {} ({}): ", account.name, sanitize_display(target_desc));
    for attempt in 0..MAX_KEY_ATTEMPTS {
        let mut key = match rpassword::prompt_password(&prompt) {
            Ok(k) => {
                secret_crypto::write_tty("\x1b[1A\x1b[2K\r");
                k
            }
            Err(_) => return None,
        };

        if key.is_empty() {
            return None;
        }

        let res = secret_crypto::decrypt_text(&account.token_encrypted, &key);
        secret_crypto::zeroize_string(&mut key);

        match res {
            Ok(token) => return Some(token),
            Err(_) => {
                if attempt + 1 < MAX_KEY_ATTEMPTS {
                    secret_crypto::write_tty(&format!("{}\n", color::red("Incorrect encryption key. Please try again.")));
                } else {
                    secret_crypto::write_tty(&format!(
                        "{}\n",
                        color::bold_red(&format!("Incorrect encryption key ({} attempts failed).", MAX_KEY_ATTEMPTS))
                    ));
                }
            }
        }
    }
    None
}

/// The arguments of a `sq git account` command that takes at most `max` names. `None` when help was asked for.
fn account_arguments(args: &[String], max: usize) -> Option<&[String]> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_git_account_help();
        return None;
    }
    if let Some(arg) = args.iter().find(|a| a.starts_with('-')).or(args.get(max)) {
        reject_argument(arg, print_git_account_help);
    }
    Some(args)
}

fn exec_ls(args: &[String]) {
    if account_arguments(args, 0).is_none() {
        return;
    }
    if let Err(e) = accounts_dir() {
        eprintln!("{}", color::bold_red(&e));
        std::process::exit(1);
    }

    let accounts = load_all_accounts();
    if accounts.is_empty() {
        println!("{}", color::yellow("No git accounts configured. Run 'sq git account add' to add one."));
        return;
    }

    let headers = vec!["NAME", "USERNAME", "DISPLAY NAME", "EMAIL", "PATH"];
    let items: Vec<Vec<String>> = accounts
        .iter()
        .map(|a| {
            let display_name = if a.display_name.is_empty() { "-".to_string() } else { sanitize_display(&a.display_name) };
            let email = if a.email.is_empty() { "-".to_string() } else { sanitize_display(&a.email) };
            let path_display = format!("~/.squirrel/git-account/{}", a.name);
            vec![a.name.clone(), sanitize_display(&a.username), display_name, email, path_display]
        })
        .collect();

    util::print(util::table_print(&headers, &items));
}

fn exec_add(args: &[String]) {
    if account_arguments(args, 0).is_none() {
        return;
    }

    let dir = match accounts_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{}", color::bold_red(&e));
            std::process::exit(1);
        }
    };

    let username = match prompt_required_text("username: ") {
        Some(v) => v,
        None => return,
    };
    if let Err(e) = validate_credential_value("username", &username) {
        eprintln!("{}", color::bold_red(&e));
        std::process::exit(1);
    }

    let mut raw_token = match secret_crypto::read_password("personal access token: ") {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error: {}", e)));
            std::process::exit(1);
        }
    };
    let mut token = raw_token.trim().to_string();
    secret_crypto::zeroize_string(&mut raw_token);

    if let Err(e) = validate_credential_value("personal access token", &token) {
        secret_crypto::zeroize_string(&mut token);
        eprintln!("{}", color::bold_red(&e));
        std::process::exit(1);
    }

    let name = loop {
        let Some(raw) = prompt_required_text("token name (e.g. github-x): ") else {
            secret_crypto::zeroize_string(&mut token);
            return;
        };
        if !is_valid_account_name(&raw) {
            eprintln!(
                "{}",
                color::red("Invalid name. Start with a letter/digit/underscore and use only letters, numbers, '-', '_', or '.'.")
            );
            continue;
        }
        let target = dir.join(&raw);
        if target.exists() {
            eprintln!("{}", color::yellow(&format!("Account '{}' already exists. Use 'sq git edit {}' to update it.", raw, raw)));
            continue;
        }
        break raw;
    };

    let display_name = match prompt_optional_text_with_default("display name (optional, for git config user.name)", "") {
        Some(v) => v,
        None => {
            secret_crypto::zeroize_string(&mut token);
            return;
        }
    };
    if let Err(e) = validate_no_control_chars("display name", &display_name) {
        secret_crypto::zeroize_string(&mut token);
        eprintln!("{}", color::bold_red(&e));
        std::process::exit(1);
    }

    let email = match prompt_optional_text_with_default("email (optional, for git config user.email)", "") {
        Some(v) => v,
        None => {
            secret_crypto::zeroize_string(&mut token);
            return;
        }
    };
    if let Err(e) = validate_no_control_chars("email", &email) {
        secret_crypto::zeroize_string(&mut token);
        eprintln!("{}", color::bold_red(&e));
        std::process::exit(1);
    }

    let mut enc_key = match prompt_new_encryption_key() {
        Some(k) => k,
        None => {
            secret_crypto::zeroize_string(&mut token);
            return;
        }
    };

    let enc_res = secret_crypto::encrypt_text(&token, &enc_key);
    secret_crypto::zeroize_string(&mut token);
    secret_crypto::zeroize_string(&mut enc_key);

    let token_encrypted = match enc_res {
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
    let Some(args) = account_arguments(args, 1) else {
        return;
    };

    let accounts = load_all_accounts();
    if accounts.is_empty() {
        println!("{}", color::yellow("No git accounts found."));
        return;
    }

    let target = if let Some(name) = args.first() {
        if !is_valid_account_name(name) {
            eprintln!("{}", color::bold_red(&format!("Invalid git account name: '{}'", name)));
            std::process::exit(1);
        }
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

    print!("remove git account '{}' ({})? [y/N]: ", color::cyan(&target.name), sanitize_display(&target.username));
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

    evict_account_cache(&target.name);

    let dir = match accounts_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{}", color::bold_red(&e));
            std::process::exit(1);
        }
    };
    let path = dir.join(&target.name);
    if let Err(e) = fs::remove_file(&path) {
        eprintln!("{}", color::bold_red(&format!("Failed to delete {}: {}", path.display(), e)));
        std::process::exit(1);
    }

    println!("{} {}", color::green("✓ removed git account:"), color::cyan(&target.name));
}

fn exec_lock(args: &[String]) {
    let Some(args) = account_arguments(args, 1) else {
        return;
    };
    if let Some(name) = args.first() {
        if !is_valid_account_name(name) {
            eprintln!("{}", color::bold_red(&format!("Invalid git account name: '{}'", name)));
            std::process::exit(1);
        }
        if load_account_by_name(name).is_none() {
            // Still try evicting an orphaned socket if one already exists (without creating .cache/)
            if let Ok(Some(sock)) = existing_cache_socket_path(name) {
                evict_socket_file(&sock);
                println!("{} {}", color::green("✓ cleared RAM cache for account:"), color::cyan(name));
                return;
            }
            eprintln!("{}", color::bold_red(&format!("Git account '{}' not found", name)));
            std::process::exit(1);
        }
        evict_account_cache(name);
        println!("{} {}", color::green("✓ cleared RAM cache for account:"), color::cyan(name));
        return;
    }

    // Evict sockets for all known accounts plus any orphaned *.sock files in cache directories
    let accounts = load_all_accounts();
    for a in &accounts {
        evict_account_cache(&a.name);
    }

    for cache_dir in existing_cache_dirs() {
        if let Ok(entries) = fs::read_dir(&cache_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) == Some("sock") {
                    evict_socket_file(&path);
                }
            }
        }
    }

    println!("{}", color::green("✓ cleared RAM credential cache for all git accounts"));
}

fn home_dir() -> Result<PathBuf, String> {
    let home = std::env::var("HOME").map_err(|_| "HOME environment variable is not set".to_string())?;
    let path = PathBuf::from(&home);
    if home.trim().is_empty() || !path.is_absolute() {
        return Err("HOME environment variable must be an absolute path".to_string());
    }
    Ok(path)
}

fn accounts_dir() -> Result<PathBuf, String> {
    Ok(home_dir()?.join(".squirrel").join("git-account"))
}

fn ensure_secure_dir(dir: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(format!("Security error: '{}' must not be a symlink", dir.display()));
        }
        if !meta.is_dir() {
            return Err(format!("'{}' exists and is not a directory", dir.display()));
        }
    } else {
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(dir).map_err(|e| format!("Failed to create {}: {}", dir.display(), e))?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = fs::symlink_metadata(dir).map_err(|e| format!("Failed to inspect {}: {}", dir.display(), e))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!("Security error: '{}' is not a regular directory", dir.display()));
        }
        let my_uid = unsafe { libc::getuid() };
        if meta.uid() != my_uid {
            return Err(format!("Security error: '{}' is owned by uid {}, expected {}", dir.display(), meta.uid(), my_uid));
        }
        if (meta.mode() & 0o077) != 0 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("Failed to restrict permissions on {}: {}", dir.display(), e))?;
        }
    }

    Ok(())
}

fn ensure_accounts_dir() -> Result<PathBuf, String> {
    let sq_root = home_dir()?.join(".squirrel");
    ensure_secure_dir(&sq_root)?;
    let dir = sq_root.join("git-account");
    ensure_secure_dir(&dir)?;
    Ok(dir)
}

fn short_fallback_cache_dir(create: bool) -> Result<PathBuf, String> {
    #[cfg(unix)]
    let uid = unsafe { libc::getuid() };
    #[cfg(not(unix))]
    let uid = 0u32;

    // Prefer user-private runtime directories (XDG_RUNTIME_DIR on Linux, per-user TMPDIR on macOS)
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.is_empty()
        && Path::new(&xdg).is_absolute()
    {
        candidates.push(PathBuf::from(xdg).join("sq-gc"));
    }
    if let Ok(tmp) = std::env::var("TMPDIR")
        && !tmp.is_empty()
        && Path::new(&tmp).is_absolute()
    {
        candidates.push(PathBuf::from(tmp).join(format!("sq-gc-{}", uid)));
    }
    candidates.push(PathBuf::from(format!("/tmp/sq-gc-{}", uid)));

    let mut last_err = String::from("Could not resolve a secure cache socket directory");
    for cand in candidates {
        // Ensure candidate + "/xxxxxxxxxxxx.sock" fits within macOS 104-byte sun_path limit
        if cand.to_string_lossy().len() + 18 > 96 {
            continue;
        }
        if !create {
            if fs::symlink_metadata(&cand).is_ok() && ensure_secure_dir(&cand).is_ok() {
                return Ok(cand);
            }
            continue;
        }
        match ensure_secure_dir(&cand) {
            Ok(()) => return Ok(cand),
            Err(e) => last_err = e,
        }
    }

    Err(last_err)
}

fn cache_socket_path(account_name: &str) -> Result<PathBuf, String> {
    if !is_valid_account_name(account_name) {
        return Err(format!("Invalid git account name '{}'", account_name));
    }

    let cache_dir = ensure_accounts_dir()?.join(".cache");
    ensure_secure_dir(&cache_dir)?;

    let candidate = cache_dir.join(format!("{}.sock", account_name));
    // macOS Unix domain socket paths are capped at 104 bytes; fall back to a short hashed path if needed
    if candidate.to_string_lossy().len() <= 96 {
        return Ok(candidate);
    }

    let digest = Sha256::digest(account_name.as_bytes());
    let short_hex: String = digest.iter().take(6).map(|b| format!("{:02x}", b)).collect();
    let fallback_dir = short_fallback_cache_dir(true)?;
    Ok(fallback_dir.join(format!("{}.sock", short_hex)))
}

fn existing_cache_socket_path(account_name: &str) -> Result<Option<PathBuf>, String> {
    if !is_valid_account_name(account_name) {
        return Err(format!("Invalid git account name '{}'", account_name));
    }

    let primary = accounts_dir()?.join(".cache").join(format!("{}.sock", account_name));
    if primary.to_string_lossy().len() <= 96 {
        return Ok(fs::symlink_metadata(&primary).ok().map(|_| primary));
    }

    let digest = Sha256::digest(account_name.as_bytes());
    let short_hex: String = digest.iter().take(6).map(|b| format!("{:02x}", b)).collect();
    if let Ok(fallback_dir) = short_fallback_cache_dir(false) {
        let p = fallback_dir.join(format!("{}.sock", short_hex));
        if fs::symlink_metadata(&p).is_ok() {
            return Ok(Some(p));
        }
    }
    Ok(None)
}

fn existing_cache_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(d) = accounts_dir() {
        let c = d.join(".cache");
        if fs::symlink_metadata(&c).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
            dirs.push(c);
        }
    }
    if let Ok(fb) = short_fallback_cache_dir(false) {
        dirs.push(fb);
    }
    dirs
}

fn credential_scope(protocol: &str, host: &str) -> String {
    format!("{}://{}", protocol.to_ascii_lowercase(), host.to_ascii_lowercase())
}

fn format_cache_helper_spec(sock: &Path) -> String {
    let quoted_sock = util::shell_single_quote(&sock.to_string_lossy());
    format!("cache --timeout={} --socket={}", CREDENTIAL_CACHE_TIMEOUT_SECS, quoted_sock)
}

fn resolve_sq_executable() -> String {
    if let Ok(exe) = std::env::current_exe() {
        let s = exe.to_string_lossy().to_string();
        // Avoid pinning ephemeral cargo build/test paths if running from a cargo target directory
        if !s.contains("/target/debug/") && !s.contains("/target/release/") && !s.is_empty() {
            return s;
        }
    }
    "sq".to_string()
}

fn format_sq_credential_helper_spec(account_name: &str, protocol: &str, host: &str) -> String {
    let sq_bin = util::shell_single_quote(&resolve_sq_executable());
    let acc = util::shell_single_quote(account_name);
    let proto = util::shell_single_quote(&protocol.to_ascii_lowercase());
    let h = util::shell_single_quote(&host.to_ascii_lowercase());
    format!("!{} git account _credential --account {} --protocol {} --host {}", sq_bin, acc, proto, h)
}

fn prime_ram_cache(sock: &Path, protocol: &str, host: &str, username: &str, token: &str) -> Result<(), String> {
    validate_credential_value("protocol", protocol)?;
    validate_credential_value("host", host)?;
    validate_credential_value("username", username)?;
    validate_credential_value("token", token)?;

    let mut payload = format!(
        "protocol={}\nhost={}\nusername={}\npassword={}\n\n",
        protocol.to_ascii_lowercase(),
        host.to_ascii_lowercase(),
        username,
        token
    );

    let mut child = Command::new("git")
        .args([
            "credential-cache",
            &format!("--timeout={}", CREDENTIAL_CACHE_TIMEOUT_SECS),
            &format!("--socket={}", sock.to_string_lossy()),
            "store",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            secret_crypto::zeroize_string(&mut payload);
            format!("Failed to spawn git credential-cache: {}", e)
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(payload.as_bytes());
    }
    secret_crypto::zeroize_string(&mut payload);

    let out = child.wait_with_output().map_err(|e| format!("Failed waiting for git credential-cache: {}", e))?;
    if !out.status.success() {
        return Err(redact_secret(&String::from_utf8_lossy(&out.stderr), token).trim().to_string());
    }
    Ok(())
}

fn evict_socket_file(sock: &Path) {
    if fs::symlink_metadata(sock).is_err() {
        return;
    }
    let status = Command::new("git")
        .args(["credential-cache", &format!("--socket={}", sock.to_string_lossy()), "exit"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    match status {
        Ok(s) if s.success() => {
            let _ = fs::remove_file(sock);
        }
        _ => {
            // Only remove stale socket if daemon is no longer listening; warn if exit command failed
            if fs::symlink_metadata(sock).is_ok() {
                eprintln!("{}", color::yellow(&format!("⚠ could not cleanly stop credential cache daemon for {}", sock.display())));
            }
        }
    }
}

fn evict_account_cache(account_name: &str) {
    if let Ok(Some(sock)) = existing_cache_socket_path(account_name) {
        evict_socket_file(&sock);
    }
}

fn configure_repo_auth(repo_dir: Option<&str>, account: &GitAccountRecord, sock: &Path, protocol: &str, host: &str) -> Result<(), String> {
    if !is_valid_account_name(&account.name) {
        return Err(format!("Invalid git account name '{}'", account.name));
    }

    let prev_account = {
        let mut cmd = Command::new("git");
        if let Some(dir) = repo_dir {
            cmd.args(["-C", dir]);
        }
        cmd.args(["config", "--local", "--get", "--", "squirrel.account"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
    };

    let run_cfg = |extra: &[&str]| -> Result<(), String> {
        let mut cmd = Command::new("git");
        if let Some(dir) = repo_dir {
            cmd.args(["-C", dir]);
        }
        cmd.arg("config").arg("--local").args(extra);
        let out = cmd.output().map_err(|e| format!("Failed to run git config: {}", e))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(())
    };

    let unset_cfg = |key: &str| {
        let mut cmd = Command::new("git");
        if let Some(dir) = repo_dir {
            cmd.args(["-C", dir]);
        }
        let _ = cmd.args(["config", "--local", "--unset-all", "--", key]).output();
    };

    run_cfg(&["--", "squirrel.account", &account.name])?;

    // Clean up legacy unscoped credential.helper entries written by earlier sq versions, and only those:
    // a helper the user configured for this repo themselves (e.g. osxkeychain, manager) is kept.
    {
        let mut cmd = Command::new("git");
        if let Some(dir) = repo_dir {
            cmd.args(["-C", dir]);
        }
        let _ = cmd.args(["config", "--local", "--unset-all", "--", "credential.helper", LEGACY_SQ_HELPER_VALUE_PATTERN]).output();
    }
    unset_cfg("credential.useHttpPath");

    let scope = credential_scope(protocol, host);
    let helper_key = format!("credential.{}.helper", scope);
    let http_path_key = format!("credential.{}.useHttpPath", scope);

    unset_cfg(&helper_key);
    run_cfg(&["--", &http_path_key, "false"])?;

    let cache_spec = format_cache_helper_spec(sock);
    let sq_spec = format_sq_credential_helper_spec(&account.name, protocol, host);

    run_cfg(&["--add", "--", &helper_key, ""])?;
    run_cfg(&["--add", "--", &helper_key, &cache_spec])?;
    run_cfg(&["--add", "--", &helper_key, &sq_spec])?;

    let switched_account = prev_account.as_deref().is_some_and(|p| p != account.name);
    if !account.display_name.is_empty() {
        run_cfg(&["--", "user.name", &account.display_name])?;
    } else if switched_account {
        unset_cfg("user.name");
    }

    if !account.email.is_empty() {
        run_cfg(&["--", "user.email", &account.email])?;
    } else if switched_account {
        unset_cfg("user.email");
    }

    Ok(())
}

fn save_account(record: &GitAccountRecord) -> Result<(), String> {
    if !is_valid_account_name(&record.name) {
        return Err(format!("Invalid git account name '{}'", record.name));
    }
    let dir = ensure_accounts_dir()?;
    let path = dir.join(&record.name);
    let mut json = serde_json::to_string_pretty(record).map_err(|e| format!("Failed to serialize account: {}", e))?;
    json.push('\n');
    secret_crypto::atomic_write_file(&path, json.as_bytes(), Some(0o600))
}

fn load_account_by_name(name: &str) -> Option<GitAccountRecord> {
    if !is_valid_account_name(name) {
        return None;
    }
    let path = accounts_dir().ok()?.join(name);
    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let content = fs::read_to_string(&path).ok()?;
    let mut rec = serde_json::from_str::<GitAccountRecord>(&content).ok()?;
    // Filename is always authoritative to prevent JSON name tampering / path traversal
    rec.name = name.to_string();
    Some(rec)
}

fn load_all_accounts() -> Vec<GitAccountRecord> {
    let Ok(dir) = accounts_dir() else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };

    let mut accounts = Vec::new();
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_valid_account_name(fname) {
            continue;
        }
        if let Ok(content) = fs::read_to_string(&path)
            && let Ok(mut rec) = serde_json::from_str::<GitAccountRecord>(&content)
        {
            rec.name = fname.to_string();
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
        let safe_user = sanitize_display(&a.username);
        let safe_email = sanitize_display(&a.email);
        let extra = if safe_email.is_empty() { safe_user } else { format!("{} <{}>", safe_user, safe_email) };
        fzf_input.push_str(&format!("{}\t\x1b[97m{}\x1b[0m{}{}\n", a.name, a.name, pad, color::gray(&extra)));
    }

    let mut cmd = Command::new("fzf");
    cmd.env("SHELL", "/bin/sh")
        .arg("--ansi")
        .arg("--no-sort")
        .arg("--layout=reverse")
        .arg(format!("--height={}", crate::cli::menu::HEIGHT))
        .arg("--highlight-line")
        .arg(format!("--prompt={}", prompt))
        .arg("--delimiter=\t")
        .arg("--with-nth=2")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    match cmd.spawn() {
        Ok(mut child) => {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(fzf_input.as_bytes());
            }
            if let Ok(out) = child.wait_with_output() {
                if !out.status.success() {
                    // fzf exit code 130/1 means user cancelled; exit code 2 means fatal fzf error
                    if out.status.code() == Some(2) {
                        return select_account_numbered(accounts, prompt);
                    }
                    return None;
                }
                let sel = String::from_utf8_lossy(&out.stdout);
                let name = sel.trim_end_matches(['\r', '\n']).split('\t').next().unwrap_or("").trim();
                return accounts.iter().find(|a| a.name == name).cloned();
            }
            None
        }
        Err(_) => select_account_numbered(accounts, prompt),
    }
}

fn select_account_numbered(accounts: &[GitAccountRecord], prompt: &str) -> Option<GitAccountRecord> {
    println!("{}", color::bold_green("select git account:"));
    for (idx, a) in accounts.iter().enumerate() {
        let safe_user = sanitize_display(&a.username);
        let safe_email = sanitize_display(&a.email);
        let extra = if safe_email.is_empty() { safe_user } else { format!("{} <{}>", safe_user, safe_email) };
        println!("  {}) {}  {}", color::cyan(&(idx + 1).to_string()), a.name, color::gray(&extra));
    }
    print!("{}", prompt);
    let _ = io::stdout().flush();
    let mut input = String::new();
    if io::stdin().read_line(&mut input).is_err() {
        return None;
    }
    let trimmed = input.trim();
    if let Ok(n) = trimmed.parse::<usize>()
        && n >= 1
        && n <= accounts.len()
    {
        return Some(accounts[n - 1].clone());
    }
    accounts.iter().find(|a| a.name == trimmed).cloned()
}

fn decrypt_account_token(account: &GitAccountRecord) -> String {
    if let Err(e) = secret_crypto::validate_encrypted_envelope(&account.token_encrypted) {
        eprintln!("{}", color::bold_red(&format!("Corrupted encrypted token for '{}': {}", account.name, e)));
        std::process::exit(1);
    }

    let prompt = format!("encryption key for {}: ", account.name);
    for attempt in 0..MAX_KEY_ATTEMPTS {
        let mut key = match secret_crypto::read_password(&prompt) {
            Ok(k) => k,
            Err(e) => {
                eprintln!("{}", color::bold_red(&format!("Error reading key: {}", e)));
                std::process::exit(1);
            }
        };

        if key.is_empty() {
            eprintln!("{}", color::yellow("cancelled"));
            std::process::exit(1);
        }

        let res = secret_crypto::decrypt_text(&account.token_encrypted, &key);
        secret_crypto::zeroize_string(&mut key);

        match res {
            Ok(token) => return token,
            Err(_) => {
                if attempt + 1 < MAX_KEY_ATTEMPTS {
                    eprintln!("{}", color::red("Incorrect encryption key. Please try again."));
                } else {
                    eprintln!("{}", color::bold_red(&format!("Incorrect encryption key ({} attempts failed).", MAX_KEY_ATTEMPTS)));
                    std::process::exit(1);
                }
            }
        }
    }

    std::process::exit(1);
}

fn prompt_new_encryption_key() -> Option<String> {
    match secret_crypto::read_password_confirmed("encryption key: ", "confirm encryption key: ") {
        Ok(k) => Some(k),
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error: {}", e)));
            std::process::exit(1);
        }
    }
}

fn prompt_required_text(label: &str) -> Option<String> {
    loop {
        print!("{}", label);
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
        && !name.starts_with('-')
        && !name.contains("..")
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

fn validate_credential_value(field: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("Error: {} cannot be empty", field));
    }
    if value.chars().any(|c| c == '\n' || c == '\r' || c == '\0' || c.is_control()) {
        return Err(format!("Error: {} contains invalid control or newline characters", field));
    }
    Ok(())
}

fn validate_no_control_chars(field: &str, value: &str) -> Result<(), String> {
    if value.chars().any(|c| c == '\n' || c == '\r' || c == '\0' || c.is_control()) {
        return Err(format!("Error: {} contains invalid control or newline characters", field));
    }
    Ok(())
}

fn sanitize_display(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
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

/// The address without a user name and a password. Host names of web addresses are written in small letters: git asks
/// for a token with the host as it is written, and the cached one is stored under the small letters.
fn clean_remote_url(url: &str) -> String {
    let trimmed = url.trim();
    let Some((scheme, after_scheme)) = trimmed.split_once("://") else {
        return trimmed.to_string();
    };
    let auth_end = after_scheme.find(['/', '?', '#']).unwrap_or(after_scheme.len());
    let (authority, path) = after_scheme.split_at(auth_end);
    let host = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http") {
        return format!("{}://{}{}", scheme.to_ascii_lowercase(), host.to_ascii_lowercase(), path);
    }
    format!("{}://{}{}", scheme, host, path)
}

fn parse_http_url_parts(clean_url: &str) -> Option<(String, String, String)> {
    if clean_url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let (raw_protocol, rest) = clean_url.split_once("://")?;
    let protocol = raw_protocol.to_ascii_lowercase();
    if protocol != "https" && protocol != "http" {
        return None;
    }
    let (host, path) = rest.split_once('/')?;
    if host.is_empty() || path.is_empty() || host.contains('@') {
        return None;
    }
    Some((protocol, host.to_ascii_lowercase(), path.to_string()))
}

fn percent_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub fn redact_url_creds_in_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find("://") {
        out.push_str(&rest[..idx + 3]);
        let after = &rest[idx + 3..];
        let token_end = after.find(|c: char| c.is_whitespace() || c == '\'' || c == '"' || c == '>').unwrap_or(after.len());
        let url_body = &after[..token_end];
        let auth_end = url_body.find(['/', '?', '#']).unwrap_or(url_body.len());
        let authority = &url_body[..auth_end];
        if let Some(at_idx) = authority.rfind('@') {
            out.push_str("***@");
            out.push_str(&url_body[at_idx + 1..]);
        } else {
            out.push_str(url_body);
        }
        rest = &after[token_end..];
    }
    out.push_str(rest);
    out
}

pub fn redact_secret(text: &str, token: &str) -> String {
    let mut cleaned = redact_url_creds_in_text(text);
    if !token.is_empty() {
        cleaned = cleaned.replace(token, "***");
        let encoded_upper = percent_encode_component(token);
        if encoded_upper != token {
            cleaned = cleaned.replace(&encoded_upper, "***");
            let encoded_lower = encoded_upper.to_ascii_lowercase();
            if encoded_lower != encoded_upper {
                cleaned = cleaned.replace(&encoded_lower, "***");
            }
        }
    }
    cleaned
}

fn git_clone_flag_takes_value(flag: &str) -> bool {
    matches!(
        flag,
        "-b" | "--branch"
            | "-o"
            | "--origin"
            | "--depth"
            | "--shallow-since"
            | "--shallow-exclude"
            | "--reference"
            | "--reference-if-able"
            | "--separate-git-dir"
            | "-c"
            | "--config"
            | "-j"
            | "--jobs"
            | "-u"
            | "--upload-pack"
            | "--template"
            | "--filter"
            | "--server-option"
            | "--bundle-uri"
            | "--ref-format"
    )
}

fn parse_git_clone_args(args: &[String]) -> Result<ParsedCloneArgs, String> {
    let mut account_flag: Option<String> = None;
    let mut git_args: Vec<String> = Vec::new();
    let mut positional: Vec<String> = Vec::new();
    let mut is_bare = false;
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
                return Err("--account requires an account name".to_string());
            }
            account_flag = Some(args[i + 1].clone());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--account=") {
            if val.is_empty() {
                return Err("--account requires an account name".to_string());
            }
            account_flag = Some(val.to_string());
            i += 1;
        } else if arg.starts_with('-') {
            if arg == "--bare" || arg == "--mirror" {
                is_bare = true;
            }
            git_args.push(arg.clone());
            if git_clone_flag_takes_value(arg) && i + 1 < args.len() {
                git_args.push(args[i + 1].clone());
                i += 2;
            } else {
                i += 1;
            }
        } else {
            positional.push(arg.clone());
            i += 1;
        }
    }

    let url = positional.first().cloned().ok_or_else(|| "repository URL is required".to_string())?;
    let explicit_dir = positional.get(1).cloned();
    if positional.len() > 2 {
        return Err(format!("unexpected extra argument: {}", positional[2]));
    }

    Ok(ParsedCloneArgs { url, account_flag, git_args, explicit_dir, is_bare })
}

fn infer_clone_dir(clean_url: &str, explicit_dir: Option<&str>, is_bare: bool) -> Option<String> {
    if let Some(d) = explicit_dir {
        return Some(d.to_string());
    }
    let without_query = clean_url.split(['?', '#']).next().unwrap_or(clean_url);
    let trimmed = without_query.trim_end_matches('/');
    let last = trimmed.rsplit('/').next()?;
    let base = last.strip_suffix(".git").unwrap_or(last);
    if base.is_empty() {
        return None;
    }
    if is_bare { Some(format!("{}.git", base)) } else { Some(base.to_string()) }
}

fn is_cloned_git_dir(dir: &str, is_bare: bool) -> bool {
    let p = Path::new(dir);
    if !p.is_dir() {
        return false;
    }
    if is_bare { p.join("HEAD").is_file() && p.join("config").is_file() } else { p.join(".git").exists() }
}

fn print_git_account_help() {
    let commands = color::bold_green("commands:");
    util::print(format!(
        r#"
info : manage encrypted git personal access tokens in ~/.squirrel/git-account (in use only in RAM, until 1h after the last use)
usage: sq git account [command]   (no args: interactive fzf menu)

{commands}
  ls        list stored git accounts
  add       add a new encrypted git account (username, PAT, name, encryption key)
  edit      edit an existing git account (same as 'sq git edit')
  rm        remove a stored git account
  lock      immediately clear the 1-hour RAM credential cache [account-name]"#
    ));
}

fn print_git_edit_help() {
    let arguments = color::bold_green("arguments:");
    util::print(format!(
        r#"
info : edit username, display name, email, or personal access token for a stored git account
usage: sq git edit [account-name]

{arguments}
  account-name   optional account name (default: interactive fzf selector)"#
    ));
}

fn print_git_clone_help() {
    let arguments = color::bold_green("arguments:");
    let options = color::bold_green("options:");
    util::print(format!(
        r#"
info : clone an HTTP(S) git repository using a stored encrypted PAT (zero PAT in .git/config, in RAM until 1h after the last use)
usage: sq git clone [url] [directory] [options]

{arguments}
  url             HTTP(S) repository URL (e.g. https://github.com/user/repo.git; prompted if omitted)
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
info : scrub plaintext PATs, refresh the credential helper (PAT in RAM until 1h after the last use), and verify access on current repo
       tests reading and pushing (nothing is pushed), and says "verified" only if the server accepted the token
usage: sq git resolve [account-name] [options]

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
    fn test_strip_and_parse_http_url() {
        let clean = clean_remote_url("https://olduser:old_pat@github.com/org/repo.git");
        assert_eq!(clean, "https://github.com/org/repo.git");

        // Git asks for a token with the host as it is written; the cache knows it in small letters
        assert_eq!(clean_remote_url("HTTPS://Me:Pat@GitHub.com:8443/Org/Repo.git"), "https://github.com:8443/Org/Repo.git");
        assert_eq!(clean_remote_url("git@GitHub.com:Org/Repo.git"), "git@GitHub.com:Org/Repo.git");
        assert_eq!(clean_remote_url("/srv/Repo.git"), "/srv/Repo.git");

        // Query strings containing '@' must not be stripped
        assert_eq!(clean_remote_url("https://github.com?email=a@b"), "https://github.com?email=a@b");

        let parts = parse_http_url_parts("HTTPS://GitHub.com/org/repo.git").unwrap();
        assert_eq!(parts, ("https".to_string(), "github.com".to_string(), "org/repo.git".to_string()));
        assert!(parse_http_url_parts("git@github.com:org/repo.git").is_none());
        assert!(parse_http_url_parts("https://evil.com\nhost=github.com/org/repo.git").is_none());

        let redacted = redact_secret("fatal: auth failed for https://u:ghp_a+b/c@github.com/o/r and ghp_a%2Bb%2Fc", "ghp_a+b/c");
        assert!(!redacted.contains("ghp_a+b/c"));
        assert!(!redacted.contains("ghp_a%2Bb%2Fc"));
        assert!(redacted.contains("***@github.com"));
    }

    #[test]
    fn test_infer_clone_dir() {
        assert_eq!(infer_clone_dir("https://github.com/andypangaribuan/squirrel.git", None, false), Some("squirrel".to_string()));
        assert_eq!(infer_clone_dir("https://github.com/andypangaribuan/squirrel/", None, false), Some("squirrel".to_string()));
        assert_eq!(infer_clone_dir("https://github.com/andypangaribuan/squirrel.git?ref=main", None, false), Some("squirrel".to_string()));
        assert_eq!(infer_clone_dir("https://github.com/andypangaribuan/squirrel.git", None, true), Some("squirrel.git".to_string()));
        assert_eq!(infer_clone_dir("https://github.com/andypangaribuan/squirrel.git", Some("my-dir"), false), Some("my-dir".to_string()));
    }

    #[test]
    fn test_parse_git_clone_args_with_flags() {
        let args: Vec<String> =
            vec!["--depth", "1", "-b", "main", "https://github.com/o/r.git", "-a", "github-x"].into_iter().map(String::from).collect();
        let parsed = parse_git_clone_args(&args).unwrap();
        assert_eq!(parsed.url, "https://github.com/o/r.git");
        assert_eq!(parsed.account_flag.as_deref(), Some("github-x"));
        assert_eq!(parsed.explicit_dir, None);
        assert_eq!(parsed.git_args, vec!["--depth", "1", "-b", "main"]);
        assert!(!parsed.is_bare);

        // Missing -a value must error
        let bad: Vec<String> = vec!["https://github.com/o/r.git", "-a"].into_iter().map(String::from).collect();
        assert!(parse_git_clone_args(&bad).is_err());
    }

    #[test]
    fn test_is_valid_account_name() {
        assert!(is_valid_account_name("github-x"));
        assert!(is_valid_account_name("gitlab_work.01"));
        assert!(!is_valid_account_name(""));
        assert!(!is_valid_account_name(".hidden"));
        assert!(!is_valid_account_name("-flag"));
        assert!(!is_valid_account_name("--help"));
        assert!(!is_valid_account_name("../escape"));
        assert!(!is_valid_account_name("bad/name"));
    }

    #[test]
    fn test_parse_credential_stdin_and_helper_quoting() {
        let (p, h) = parse_credential_stdin("protocol=https\nhost=github.com\npath=org/repo.git\n\n");
        assert_eq!(p.as_deref(), Some("https"));
        assert_eq!(h.as_deref(), Some("github.com"));

        let spec = format_cache_helper_spec(Path::new("/Users/John Doe/.squirrel/git-account/.cache/github-x.sock"));
        assert!(spec.contains("--socket='/Users/John Doe/.squirrel/git-account/.cache/github-x.sock'"));

        assert!(validate_credential_value("token", "abc\nquit=1").is_err());
        assert!(validate_credential_value("token", "ghp_valid123").is_ok());
    }

    #[test]
    fn test_render_interactive_account_menu_and_filter() {
        let full = render_interactive_account_menu("");
        let lines: Vec<&str> = full.lines().collect();
        // 1 header + 5 actions (ls, add, edit, rm, lock) = 6 lines
        assert_eq!(lines.len(), 6);
        assert!(lines[0].starts_with("H\t") && lines[0].contains("git account"));
        assert!(lines[1].ends_with("\tls"));
        assert!(lines[2].ends_with("\tadd"));
        assert!(lines[3].ends_with("\tedit"));
        assert!(lines[4].ends_with("\trm"));
        assert!(lines[5].ends_with("\tlock"));

        let filtered = render_interactive_account_menu("rm");
        assert!(filtered.lines().any(|l| l.ends_with("\trm")));
        assert!(!filtered.lines().any(|l| l.ends_with("\tadd")));
    }
}
