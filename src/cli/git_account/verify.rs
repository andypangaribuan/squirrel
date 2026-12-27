/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! What `sq git resolve` can say about a token. A repository that anyone can read answers without looking at the
//! token, so a request that works proves nothing by itself. It counts only if the server asked for a login and took it.

use std::io::Write;
use std::process::{Command, Stdio};

/// First credential helper in the chain. It knows no login, it only writes down what git wants from its helpers:
/// `get` (the server asks for a login), `store` (it was accepted) or `erase` (it was rejected).
const LOG_HELPER: &str = "!f() { echo \"sq-login:$1\" >&2; }; f";
const LOG_MARK: &str = "sq-login:";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    Read,
    Push,
}

/// What one request says about the token. The texts are git's own messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The server asked for a login and accepted the token
    Accepted,
    /// It worked, but the server never asked for a login
    NotAsked,
    /// The server asked for a login and did not accept the token (401)
    Rejected(String),
    /// The server took the token, but does not allow this (403)
    Forbidden(String),
    /// Everything else: no network, not found, server error, ...
    Failed { asked: bool, message: String },
}

/// The answer for pushing, or the address pushes go to when that is not a place this token is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Push {
    Tested(Answer),
    Elsewhere(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Verified,
    /// Nothing speaks against the token, but nothing proved it either
    Unproven,
    /// The token does not work here
    Useless,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Verdict {
    pub state: State,
    /// What was tested and what came out
    pub text: String,
    /// Git's message about the request that did not work, may be empty
    pub message: String,
}

/// Asks the server for the list of branches, the way a fetch or a push starts. This changes nothing on the server.
pub fn ask(url: &str, token_helper: &str, service: Service) -> Answer {
    let mut cmd = Command::new("git");
    // Only the given helper may answer. Another stored login, or one typed into a window, would prove something else.
    cmd.env("LC_ALL", "C").env("GIT_TERMINAL_PROMPT", "0").env("GIT_ASKPASS", "");
    cmd.args(["-c", "credential.useHttpPath=false", "-c", "credential.helper="]);
    cmd.args(["-c", &format!("credential.helper={}", LOG_HELPER), "-c", &format!("credential.helper={}", token_helper)]);
    let input = match service {
        Service::Read => {
            cmd.args(["ls-remote", "--heads", "--", url]);
            ""
        }
        // `git push` starts this program and this conversation (man gitremote-helpers)
        Service::Push => {
            let protocol = url.split("://").next().unwrap_or_default().to_ascii_lowercase();
            cmd.args([&format!("remote-{}", protocol), url, url]);
            "list for-push\n\n"
        }
    };

    let output = cmd.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().and_then(|mut child| {
        if let Some(mut stdin) = child.stdin.take() {
            // Git may end before it reads this; its exit code says what happened
            let _ = stdin.write_all(input.as_bytes());
        }
        child.wait_with_output()
    });
    match output {
        Ok(output) => judge(output.status.success(), &String::from_utf8_lossy(&output.stderr)),
        Err(e) => Answer::Failed { asked: false, message: format!("failed to run git: {}", e) },
    }
}

fn judge(success: bool, stderr: &str) -> Answer {
    let (log, messages): (Vec<&str>, Vec<&str>) = stderr.lines().partition(|line| line.starts_with(LOG_MARK));
    let has = |operation: &str| log.iter().any(|line| line[LOG_MARK.len()..].trim() == operation);
    let message = messages.join("\n").trim().to_string();
    match success {
        true if has("store") => Answer::Accepted,
        true => Answer::NotAsked,
        false if has("erase") => Answer::Rejected(message),
        false if has("get") && message.contains("returned error: 403") => Answer::Forbidden(message),
        false => Answer::Failed { asked: has("get"), message },
    }
}

/// `push` is only asked for when reading works.
pub fn verdict(read: Answer, push: impl FnOnce() -> Push) -> Verdict {
    let result = |state: State, text: &str, message: String| Verdict { state, text: text.to_string(), message };
    match read {
        Answer::Accepted => match push() {
            Push::Tested(Answer::Accepted) => result(State::Verified, "it can read and push", String::new()),
            Push::Tested(Answer::NotAsked) => result(State::Verified, "it can read; pushing works without it", String::new()),
            Push::Tested(Answer::Rejected(message) | Answer::Forbidden(message)) => {
                result(State::Verified, "it can read, but NOT push", message)
            }
            Push::Tested(Answer::Failed { message, .. }) => {
                result(State::Verified, "it can read; whether it can push is not known, that test failed", message)
            }
            Push::Elsewhere(url) => {
                let text = format!("it can read; pushing was not tested, because pushes go to {}", url);
                result(State::Verified, &text, String::new())
            }
        },
        Answer::NotAsked => match push() {
            Push::Tested(Answer::Accepted) => result(State::Verified, "it can push; reading works without it", String::new()),
            Push::Tested(Answer::NotAsked) => {
                let hint = "If it should have asked: git may have used another login (~/.netrc, http.extraHeader).";
                result(State::Unproven, "the server did not ask for it, neither to read nor to push", hint.to_string())
            }
            Push::Tested(Answer::Rejected(message)) => {
                result(State::Useless, "the server did not accept it for pushing, and reading works without it", message)
            }
            Push::Tested(Answer::Forbidden(message)) => {
                result(State::Unproven, "reading works without it, and the server refused to let it push", message)
            }
            Push::Tested(Answer::Failed { message, .. }) => {
                result(State::Unproven, "reading works without it, and the test for pushing failed", message)
            }
            Push::Elsewhere(url) => {
                let text = format!("reading works without it, and pushes go to {}", url);
                result(State::Unproven, &text, String::new())
            }
        },
        Answer::Rejected(message) => result(State::Useless, "the server did not accept it", message),
        Answer::Forbidden(message) => result(State::Useless, "the server does not let it read this repository", message),
        Answer::Failed { asked: true, message } => result(State::Useless, "this repository cannot be read with it", message),
        Answer::Failed { asked: false, message } => result(State::Useless, "the repository cannot be reached", message),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read};
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn test_judge() {
        assert_eq!(judge(true, "sq-login:get\nsq-login:store\n"), Answer::Accepted);
        // Works for everybody, or with a login from ~/.netrc that git does not know of
        assert_eq!(judge(true, ""), Answer::NotAsked);
        assert_eq!(judge(true, "warning: something else\n"), Answer::NotAsked);
        let rejected = "sq-login:get\nsq-login:erase\nremote: Invalid token.\nfatal: Authentication failed for 'https://x/'\n";
        assert_eq!(
            judge(false, rejected),
            Answer::Rejected("remote: Invalid token.\nfatal: Authentication failed for 'https://x/'".into())
        );
        let forbidden = "fatal: unable to access 'https://x/': The requested URL returned error: 403";
        assert_eq!(judge(false, &format!("sq-login:get\n{}\n", forbidden)), Answer::Forbidden(forbidden.into()));
        // Without a login this is a server that accepts no pushes from anyone
        assert_eq!(judge(false, forbidden), Answer::Failed { asked: false, message: forbidden.into() });
        let missing = "sq-login:get\nfatal: repository 'https://x/' not found\n";
        assert_eq!(judge(false, missing), Answer::Failed { asked: true, message: "fatal: repository 'https://x/' not found".into() });
    }

    #[test]
    fn test_verified_needs_an_accepted_login() {
        let text = || "message".to_string();
        let failed = |asked| Answer::Failed { asked, message: text() };
        let answers =
            || [Answer::Accepted, Answer::NotAsked, Answer::Rejected(text()), Answer::Forbidden(text()), failed(true), failed(false)];
        for read in answers() {
            for push in answers().into_iter().map(Push::Tested).chain([Push::Elsewhere("git@host:x.git".into())]) {
                let is_proven =
                    matches!(read, Answer::Accepted) || matches!((&read, &push), (Answer::NotAsked, Push::Tested(Answer::Accepted)));
                let result = verdict(read.clone(), || push.clone());
                assert_eq!(result.state == State::Verified, is_proven, "{:?} {:?}", read, push);
                let says_push = ["it can read and push", "it can push; reading works without it"].contains(&result.text.as_str());
                assert_eq!(says_push, is_proven && push == Push::Tested(Answer::Accepted), "{:?} {:?}", read, push);
            }
        }
        for read in [Answer::Rejected(text()), Answer::Forbidden(text()), failed(true), failed(false)] {
            assert_eq!(verdict(read, || panic!("pushing was tested although reading failed")).state, State::Useless);
        }
        assert_eq!(verdict(Answer::NotAsked, || Push::Tested(Answer::Rejected(text()))).state, State::Useless);
    }

    /// A git server that only knows how a fetch and a push start. The path says who may do what.
    fn serve(stream: TcpStream) -> std::io::Result<()> {
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut request = String::new();
        while !request.ends_with("\r\n\r\n") && reader.read_line(&mut request)? > 0 {}
        let is_push = request.lines().next().unwrap_or_default().contains("git-receive-pack");
        // base64 of `u:good`, `u:read-only` and `u:expired`
        let login = ["dTpnb29k", "dTpyZWFkLW9ubHk=", "dTpleHBpcmVk"].iter().position(|t| request.contains(&format!("Basic {}\r\n", t)));
        let needs_login = request.starts_with("GET /private.git/") || (is_push && request.starts_with("GET /public.git/"));
        let (status, body) = match login {
            _ if is_push && request.starts_with("GET /mirror.git/") => ("403 Forbidden", "No pushes here.\n".to_string()),
            None | Some(2) if needs_login => ("401 Unauthorized", "Invalid username or token.\n".to_string()),
            Some(1) if is_push && needs_login => ("403 Forbidden", "Permission denied to u.\n".to_string()),
            _ => {
                let service = if is_push { "git-receive-pack" } else { "git-upload-pack" };
                let line = |text: String| format!("{:04x}{}", text.len() + 4, text);
                let branch = line(format!("{} refs/heads/main\0 agent=test\n", "1".repeat(40)));
                ("200 OK", format!("{}0000{}0000", line(format!("# service={}\n", service)), branch))
            }
        };
        let service = if is_push { "receive" } else { "upload" };
        let kind =
            if status.starts_with("200") { format!("application/x-git-{}-pack-advertisement", service) } else { "text/plain".into() };
        let login = if status.starts_with("401") { "WWW-Authenticate: Basic realm=\"test\"\r\n" } else { "" };
        let head = format!("HTTP/1.1 {}\r\n{}Content-Type: {}\r\nContent-Length: {}\r\n", status, login, kind, body.len());
        reader.get_mut().write_all(format!("{}Connection: close\r\n\r\n{}", head, body).as_bytes())?;
        reader.get_mut().shutdown(std::net::Shutdown::Write)?;
        reader.read_to_end(&mut Vec::new()).map(|_| ())
    }

    #[test]
    fn test_ask_a_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || listener.incoming().flatten().for_each(|stream| drop(serve(stream))));

        let test = |repo: &str, token: &str| {
            let url = format!("{}/{}.git", base, repo);
            let helper = format!("!f() {{ test \"$1\" != get || printf 'username=u\\npassword={}\\n'; }}; f", token);
            let result = verdict(ask(&url, &helper, Service::Read), || Push::Tested(ask(&url, &helper, Service::Push)));
            (result.state, result.text, result.message)
        };
        let short = |(state, text, _): (State, String, String)| (state, text);
        let is = |state: State, text: &str| (state, text.to_string());

        assert_eq!(short(test("private", "good")), is(State::Verified, "it can read and push"));
        let read_only = test("private", "read-only");
        assert!(read_only.2.contains("Permission denied to u."), "{}", read_only.2);
        assert_eq!(short(read_only), is(State::Verified, "it can read, but NOT push"));
        let expired = test("private", "expired");
        assert!(expired.2.contains("Invalid username or token.") && !expired.2.contains(LOG_MARK), "{}", expired.2);
        assert_eq!(short(expired), is(State::Useless, "the server did not accept it"));

        // Anyone can read this one, so only the test for pushing says something
        assert_eq!(short(test("public", "good")), is(State::Verified, "it can push; reading works without it"));
        assert_eq!(test("public", "read-only").0, State::Unproven);
        assert_eq!(test("public", "expired").0, State::Useless);

        for token in ["good", "expired"] {
            let open = "the server did not ask for it, neither to read nor to push";
            assert_eq!(short(test("open", token)), is(State::Unproven, open));
            let mirror = "reading works without it, and the test for pushing failed";
            assert_eq!(short(test("mirror", token)), is(State::Unproven, mirror));
        }
    }
}
