/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Sends a message to where the admin reads it: Telegram, Slack, Discord, ntfy, a webhook or e-mail.
//!
//! Always through `curl --config -`: the address, tokens and passwords go in on stdin, so they never show up in the
//! process list. Error texts are cleaned of them before anybody sees one.

use super::{net, sys};
use crate::util;
use base64::Engine;
use serde_json::{Value, json};

pub const CHANNELS: &[&str] = &["telegram", "slack", "discord", "ntfy", "webhook", "mail"];

/// Where messages go. Every address but the one of the mail server is a secret: whoever knows it can write there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Channel {
    Telegram {
        token: String,
        chat: String,
    },
    /// An "incoming webhook" of Slack, or of a service that takes the same format (Mattermost, Rocket.Chat).
    Slack {
        url: String,
    },
    Discord {
        url: String,
    },
    /// `https://ntfy.sh/<topic>` or a server of your own. A login goes into the address: `https://user:password@…`, or
    /// `https://:tk_…@…` with an access token.
    Ntfy {
        url: String,
    },
    /// A POST with JSON to any address.
    Webhook {
        url: String,
    },
    /// `smtps://smtp.example.com:465`, `smtp://smtp.example.com:587` (with STARTTLS), or `local` for the server's own
    /// `sendmail`.
    Mail {
        server: String,
        user: String,
        password: String,
        from: String,
        to: String,
    },
}

/// What is told.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    /// `web-1: 2 new findings`
    pub title: String,
    pub text: String,
    /// Something is broken or open now.
    pub urgent: bool,
    /// The same for a program (webhook).
    pub data: Value,
}

impl Channel {
    pub fn name(&self) -> &'static str {
        match self {
            Channel::Telegram { .. } => "telegram",
            Channel::Slack { .. } => "slack",
            Channel::Discord { .. } => "discord",
            Channel::Ntfy { .. } => "ntfy",
            Channel::Webhook { .. } => "webhook",
            Channel::Mail { .. } => "mail",
        }
    }

    /// For people: where it goes, without anything secret.
    pub fn label(&self) -> String {
        match self {
            Channel::Telegram { chat, .. } => format!("telegram (chat {})", chat),
            Channel::Mail { to, server, .. } => format!("mail to {} (through {})", to, server),
            Channel::Slack { url } | Channel::Discord { url } | Channel::Ntfy { url } | Channel::Webhook { url } => {
                format!("{} ({})", self.name(), mask_url(url))
            }
        }
    }

    fn secrets(&self) -> Vec<&str> {
        match self {
            Channel::Telegram { token, .. } => vec![token],
            Channel::Slack { url } | Channel::Discord { url } | Channel::Ntfy { url } | Channel::Webhook { url } => vec![url],
            Channel::Mail { password, .. } => vec![password],
        }
    }

    pub fn send(&self, m: &Message) -> Result<(), String> {
        let sent = match self {
            Channel::Mail { server, .. } if server == "local" => self.send_local_mail(m),
            Channel::Mail { .. } => self.send_mail(m),
            _ => match call(&self.request(m)) {
                Ok((status, _)) if (200..300).contains(&status) => Ok(()),
                Ok((status, body)) => Err(refused(status, &body, &self.secrets())),
                Err(e) => Err(e),
            },
        };
        sent.map_err(|e| format!("{}: {}", self.name(), without_secrets(&e, &self.secrets())))
    }

    /// The options of the curl call, for everything but mail.
    fn request(&self, m: &Message) -> Vec<(&'static str, String)> {
        let whole = |limit: usize| cut(&format!("{}\n\n{}", m.title, m.text), limit);
        let post = |url: &str, body: Value| {
            vec![("url", url.to_string()), ("header", "Content-Type: application/json".to_string()), ("data-raw", body.to_string())]
        };
        match self {
            Channel::Telegram { token, chat } => post(
                &format!("https://api.telegram.org/bot{}/sendMessage", token),
                json!({ "chat_id": chat, "text": whole(3_900), "disable_web_page_preview": true }),
            ),
            Channel::Slack { url } => {
                let text = whole(3_500).replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
                post(url, json!({ "text": text }))
            }
            Channel::Discord { url } => {
                let mut text = String::new();
                for c in whole(1_600).chars() {
                    if "\\*_~`|>#".contains(c) {
                        text.push('\\');
                    }
                    text.push(c);
                }
                let text = cut(&text, 1_950);
                // names in a finding must not call anybody
                post(url, json!({ "content": text, "allowed_mentions": { "parse": [] } }))
            }
            Channel::Ntfy { url } => {
                let ascii: String = m.title.chars().map(|c| if c.is_ascii() && !c.is_ascii_control() { c } else { '?' }).collect();
                vec![
                    ("url", url.clone()),
                    ("header", format!("Title: {}", ascii)),
                    ("header", format!("Priority: {}", if m.urgent { "high" } else { "default" })),
                    ("header", format!("Tags: {}", if m.urgent { "rotating_light" } else { "computer" })),
                    // what is longer than 4096 bytes becomes an attachment, and a server without room for them refuses it
                    ("data-raw", cut(&m.text, 4_000)),
                ]
            }
            Channel::Webhook { url } => {
                let mut body = with_room(m.data.clone(), LISTS_AT_MOST);
                body["title"] = json!(cut(&m.title, 1_000));
                body["text"] = json!(cut(&m.text, 10_000));
                post(url, body)
            }
            Channel::Mail { .. } => Vec::new(),
        }
    }

    fn mail_text(&self, m: &Message) -> String {
        let Channel::Mail { from, to, .. } = self else { return String::new() };
        let base64 = |t: &str| base64::engine::general_purpose::STANDARD.encode(t);
        let subject = if m.title.is_ascii() { m.title.clone() } else { format!("=?UTF-8?B?{}?=", base64(&m.title)) };
        // base64 lines: no line is too long, and none starts with a dot
        let body: Vec<String> = base64(&m.text).as_bytes().chunks(76).map(|c| String::from_utf8_lossy(c).to_string()).collect();
        let now = sys::epoch_now();
        let mut lines = vec![
            format!("From: {}", from),
            format!("To: {}", to),
            format!("Subject: {}", subject),
            format!("Date: {}", mail_date(now)),
            format!("Message-ID: <{:x}.{:x}@sq>", now, rand::random::<u64>()),
            "MIME-Version: 1.0".to_string(),
            "Content-Type: text/plain; charset=utf-8".to_string(),
            "Content-Transfer-Encoding: base64".to_string(),
            "Auto-Submitted: auto-generated".to_string(),
            String::new(),
        ];
        lines.extend(body);
        lines.join("\r\n") + "\r\n"
    }

    fn send_mail(&self, m: &Message) -> Result<(), String> {
        let Channel::Mail { server, user, password, from, to } = self else { return Ok(()) };
        // the path is the name curl introduces itself with
        let url = format!("{}/{}", server, own_name(&util::exec("uname -n", false, false).1, bare_address(from)));
        let mut options = vec![("url", url), ("mail-from", bare_address(from).to_string())];
        options.extend(to.split(',').map(|to| ("mail-rcpt", bare_address(to).to_string())));
        if !user.is_empty() {
            options.push(("user", format!("{}:{}", user, password)));
        }
        // curl reads the options on stdin, so the mail has to come from a file
        let dir = crate::temp::TempDir::new()?;
        let file = dir.path().join("mail");
        std::fs::write(&file, self.mail_text(m)).map_err(|e| e.to_string())?;
        options.push(("upload-file", file.to_string_lossy().to_string()));
        if let Some(host) = server.strip_prefix("smtp://") {
            // the password and the message must not cross the internet in plain text
            options.push((if is_inside(host) { "ssl" } else { "ssl-reqd" }, String::new()));
        }
        run_curl(&options).map(|_| ())
    }

    fn send_local_mail(&self, m: &Message) -> Result<(), String> {
        let Channel::Mail { from, .. } = self else { return Ok(()) };
        let cmd = format!("sendmail -t -i -f {}", util::shell_single_quote(bare_address(from)));
        let (is_err, out) = util::exec_stdin(&cmd, &self.mail_text(m).replace("\r\n", "\n"), false, false);
        if is_err { Err(format!("sendmail: {}", last_line(&out))) } else { Ok(()) }
    }
}

/// Ask an address to be called: the heartbeat of a service that tells you when a server has gone quiet.
pub fn ping(url: &str) -> Result<(), String> {
    let result = match call(&[("url", url.to_string())]) {
        Ok((status, _)) if (200..300).contains(&status) => Ok(()),
        Ok((status, body)) => Err(refused(status, &body, &[url])),
        Err(e) => Err(e),
    };
    result.map_err(|e| format!("heartbeat: {}", without_secrets(&e, &[url])))
}

/// The chats that wrote to a Telegram bot lately: (id, name). A bot can only write to who wrote to it first.
pub fn telegram_chats(token: &str) -> Result<Vec<(String, String)>, String> {
    let clean = |e: String| without_secrets(&e, &[token]);
    let (status, body) = call(&[("url", format!("https://api.telegram.org/bot{}/getUpdates", token))]).map_err(clean)?;
    if status != 200 {
        return Err(refused(status, &body, &[token]));
    }
    Ok(parse_chats(&body))
}

fn parse_chats(body: &str) -> Vec<(String, String)> {
    let reply: Value = serde_json::from_str(body).unwrap_or_default();
    let mut chats: Vec<(String, String)> = Vec::new();
    for update in reply["result"].as_array().into_iter().flatten().rev() {
        let kinds = ["message", "edited_message", "channel_post", "my_chat_member"];
        let Some(chat) = kinds.iter().map(|k| &update[*k]["chat"]).find(|c| c["id"].is_i64()) else { continue };
        let text = |key: &str| chat[key].as_str().unwrap_or_default().to_string();
        let name = [text("title"), text("username"), format!("{} {}", text("first_name"), text("last_name")).trim().to_string()];
        let name: String = name.into_iter().find(|n| !n.is_empty()).unwrap_or_default().chars().filter(|c| !c.is_control()).collect();
        let id = chat["id"].to_string();
        if chats.iter().all(|(known, _)| *known != id) {
            chats.push((id, format!("{} ({})", name, text("type"))));
        }
    }
    chats
}

// ---------------------------------------------------------------------------------------------------------------------
// curl
// ---------------------------------------------------------------------------------------------------------------------

/// A value in a curl config file.
fn quoted(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn config(options: &[(&'static str, String)]) -> String {
    options
        .iter()
        .map(|(name, value)| if value.is_empty() { format!("{}\n", name) } else { format!("{} = {}\n", name, quoted(value)) })
        .collect()
}

/// Run curl with these options; its output, or what it says went wrong.
fn run_curl(options: &[(&'static str, String)]) -> Result<String, String> {
    let mut all: Vec<(&'static str, String)> =
        vec![("silent", String::new()), ("show-error", String::new()), ("max-time", "30".to_string())];
    all.extend(options.iter().cloned());
    let (is_err, out) = util::exec_stdin("curl --config -", &config(&all), false, false);
    if is_err { Err(curl_error(&out)) } else { Ok(out) }
}

/// An HTTP call: the status and what the server answered.
fn call(options: &[(&'static str, String)]) -> Result<(u16, String), String> {
    let mut all = options.to_vec();
    all.push(("write-out", "\\n%{http_code}".to_string()));
    let out = run_curl(&all)?;
    let (body, status) = out.trim_end().rsplit_once('\n').unwrap_or(("", out.trim()));
    Ok((status.trim().parse().map_err(|_| format!("no answer: {}", last_line(&out)))?, body.trim().to_string()))
}

/// `HTTP 401: Unauthorized`
fn refused(status: u16, body: &str, secrets: &[&str]) -> String {
    let reply: Option<Value> = serde_json::from_str(body).ok();
    let said = reply.as_ref().and_then(|v| ["description", "message", "error"].iter().find_map(|k| v[*k].as_str()));
    // the secrets go before the line is cut: half of one would stay
    let said = without_secrets(said.unwrap_or(body).lines().next().unwrap_or_default(), secrets);
    let said: String = said.chars().filter(|c| !c.is_control()).take(200).collect();
    if said.is_empty() { format!("HTTP {}", status) } else { format!("HTTP {}: {}", status, said) }
}

/// `curl: (60) SSL certificate problem: …`; the lines after it explain certificates in general.
fn curl_error(out: &str) -> String {
    out.lines().map(str::trim).rfind(|l| l.starts_with("curl: (")).map_or_else(|| last_line(out), String::from)
}

/// How this server introduces itself to a mail server: some refuse a name without a domain.
fn own_name(host: &str, sender: &str) -> String {
    let host: String = host.trim().chars().filter(|c| c.is_ascii_alphanumeric() || "-.".contains(*c)).collect();
    let domain = sender.rsplit('@').next().unwrap_or_default();
    if host.is_empty() || host.contains('.') || domain.is_empty() { host } else { format!("{}.{}", host, domain) }
}

fn last_line(out: &str) -> String {
    out.lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap_or("no answer").to_string()
}

/// A part of an address that is long enough to be a token, not a word (`webhooks`, `services`).
const TOKEN_LEN: usize = 12;

/// What must not be told of an address: all of it, and what comes after the host in pieces. Servers like to name the path
/// they were asked for (`Cannot POST /webhook/4f1c…`).
fn secret_parts(url: &str) -> Vec<&str> {
    let mut parts = vec![url];
    let Some((_, rest)) = url.split_once("://") else { return parts };
    let (host, rest) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    let (path, query) = rest.split_at(rest.find(['?', '#']).unwrap_or(rest.len()));
    let login = host.rsplit_once('@').map_or("", |(login, _)| login);
    parts.extend([rest, path, path.rsplit('/').next().unwrap_or(""), query, login]);
    parts.extend(login.split_once(':').map(|(_, password)| password));
    parts.extend(query.split(['?', '&', '#']).filter_map(|p| p.split_once('=')).map(|(_, value)| value));
    parts.extend(path.split('/').filter(|p| p.len() >= TOKEN_LEN));
    // (`/x` or `id=5` would only spoil the text)
    parts.retain(|p| p.trim_matches(['/', '?']).len() >= 4);
    // the longest first: a piece of it, taken out before, would leave the rest
    parts.sort_by_key(|p| std::cmp::Reverse(p.len()));
    parts
}

fn without_secrets(text: &str, secrets: &[&str]) -> String {
    let parts = secrets.iter().filter(|s| !s.is_empty()).flat_map(|s| secret_parts(s));
    // JSON may write `/` as `\/`
    parts.fold(text.to_string(), |text, part| text.replace(part, "***").replace(&part.replace('/', "\\/"), "***"))
}

/// `https://hooks.slack.com/services/…`: the host is enough to recognize it, the rest is the secret.
pub fn mask_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else { return "…".to_string() };
    let host = rest.split(['/', '?']).next().unwrap_or_default();
    format!("{}://{}/…", scheme, host.rsplit('@').next().unwrap_or_default())
}

/// This server itself or a private address: `10.0.0.5:8080`, `[::1]:25`, `user:password@localhost`.
fn is_inside(host: &str) -> bool {
    let host = host.rsplit('@').next().unwrap_or_default();
    let name = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => host.split(':').next().unwrap_or_default(),
    };
    name == "localhost" || net::parse_ip(name).is_some_and(|ip| ip.is_loopback() || sys::is_private_address(name))
}

/// An address messages can go to: `https`, or `http` inside a private network. The token in it, and what is wrong with
/// this server, must not cross the internet in plain text.
pub fn check_url(raw: &str) -> Result<String, String> {
    let url = raw.trim();
    let (scheme, rest) = url.split_once("://").ok_or("not an address: it starts with https://")?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if host.is_empty() || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("not an address: https://<host>/<path>".to_string());
    }
    match scheme {
        "https" => Ok(url.to_string()),
        "http" if is_inside(host) => Ok(url.to_string()),
        "http" => Err("use https: with http everybody on the way can read the messages and the address".to_string()),
        _ => Err("not an address: it starts with https://".to_string()),
    }
}

/// `smtps://host[:port]`, `smtp://host[:port]` or `local`; a bare host name means `smtps://`.
pub fn check_mail_server(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw == "local" {
        return Ok(raw.to_string());
    }
    let (scheme, host) = raw.split_once("://").unwrap_or(("smtps", raw));
    let host = host.trim_end_matches('/');
    let ok = !host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c));
    let port = host.rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok());
    match scheme {
        "smtps" if ok => Ok(format!("smtps://{}{}", host, if port { "" } else { ":465" })),
        "smtp" if ok => Ok(format!("smtp://{}{}", host, if port { "" } else { ":587" })),
        _ => Err("not a mail server: smtps://smtp.example.com:465, smtp://smtp.example.com:587 or local".to_string()),
    }
}

/// `andy@example.com`, also with a name in front (`Andy <andy@example.com>`) or several with commas.
pub fn check_mail_address(raw: &str) -> Result<String, String> {
    let list: Vec<&str> = raw.split(',').map(str::trim).filter(|a| !a.is_empty()).collect();
    let ok = |a: &&str| {
        let bare = bare_address(a);
        let parts = bare.split_once('@');
        parts.is_some_and(|(user, host)| !user.is_empty() && !host.is_empty() && !host.contains('@'))
            && !bare.starts_with('-')
            && !a.chars().any(char::is_control)
            && !bare.chars().any(|c| c.is_whitespace() || "<>\"".contains(c))
    };
    if !list.is_empty() && list.iter().all(ok) { Ok(list.join(", ")) } else { Err(format!("not a mail address: {}", raw.trim())) }
}

fn bare_address(address: &str) -> &str {
    match address.split_once('<') {
        Some((_, rest)) => rest.split('>').next().unwrap_or_default().trim(),
        None => address.trim(),
    }
}

/// `Thu, 24 Dec 2026 21:55:00 +0000`
fn mail_date(epoch: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let days = (epoch / 86_400) as i64;
    let ((y, m, d), secs) = (sys::civil_from_days(days), epoch % 86_400);
    let (day, month) = (DAYS[(days % 7) as usize], MONTHS[(m - 1) as usize]);
    format!("{}, {:02} {} {} {:02}:{:02}:{:02} +0000", day, d, month, y, secs / 3_600, secs % 3_600 / 60, secs % 60)
}

/// Bytes of the lists in a webhook's message, the way curl gets them. An account can make as many findings as it likes,
/// and curl 7 takes no line of more than 100 KB: nobody would hear of anything any more.
const LISTS_AT_MOST: usize = 50_000;

/// The lists of findings without those that are too many, and how many that are.
fn with_room(mut data: Value, limit: usize) -> Value {
    let (mut left, mut without) = (limit, 0);
    for name in ["new", "worse", "missed", "gone"] {
        let Some(list) = data.get_mut(name).and_then(Value::as_array_mut) else {
            continue;
        };
        let size = |item: &Value| quoted(&item.to_string()).len();
        let fits = list.iter().take_while(|item| left.checked_sub(size(item)).inspect(|rest| left = *rest).is_some()).count();
        without += list.len() - fits;
        list.truncate(fits);
    }
    if without > 0 {
        data["left_out"] = json!(without);
    }
    data
}

/// The first `limit` bytes, in whole lines. Every service has a limit of its own, and counts bytes, characters or halves
/// of them: no text has more of anything than bytes.
fn cut(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_string();
    }
    let mut out = String::new();
    let mut left = limit.saturating_sub(40);
    for line in text.lines() {
        let len = line.len() + 1;
        if len > left {
            // a single line that is longer than everything allowed
            if out.is_empty() {
                out = line[..line.floor_char_boundary(left)].to_string();
                out.push('\n');
            }
            break;
        }
        out.push_str(line);
        out.push('\n');
        left -= len;
    }
    out.push_str("… more: sq linux review");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message() -> Message {
        Message {
            title: "web-1: 1 new finding".into(),
            text: "✗ docker: <db> \"x\" is open to everyone @everyone *now*\n    fix: sq linux docker review".into(),
            urgent: true,
            data: json!({ "host": "web-1" }),
        }
    }

    fn option<'a>(options: &'a [(&'static str, String)], name: &str) -> Vec<&'a str> {
        options.iter().filter(|(n, _)| *n == name).map(|(_, v)| v.as_str()).collect()
    }

    fn body(options: &[(&'static str, String)]) -> Value {
        serde_json::from_str(option(options, "data-raw")[0]).unwrap()
    }

    #[test]
    fn test_requests() {
        let m = message();
        let r = Channel::Telegram { token: "12:ab".into(), chat: "-100".into() }.request(&m);
        assert_eq!(option(&r, "url"), ["https://api.telegram.org/bot12:ab/sendMessage"]);
        assert_eq!(body(&r)["chat_id"], "-100");
        assert_eq!(body(&r)["text"], format!("{}\n\n{}", m.title, m.text), "sent as plain text, nothing in it means anything");

        let r = Channel::Slack { url: "https://hooks.slack.com/services/x".into() }.request(&m);
        assert!(body(&r)["text"].as_str().unwrap().contains("&lt;db&gt;"));

        let r = Channel::Discord { url: "https://discord.com/api/webhooks/x".into() }.request(&m);
        assert!(body(&r)["content"].as_str().unwrap().contains("\\*now\\*"));
        assert_eq!(body(&r)["allowed_mentions"]["parse"], json!([]));

        let r = Channel::Ntfy { url: "https://ntfy.sh/topic".into() }.request(&m);
        assert_eq!(option(&r, "header"), ["Title: web-1: 1 new finding", "Priority: high", "Tags: rotating_light"]);
        let odd = Message { title: "wéb\r\nX-Evil: 1".into(), ..message() };
        let r = Channel::Ntfy { url: "https://ntfy.sh/topic".into() }.request(&odd);
        assert_eq!(option(&r, "header")[0], "Title: w?b??X-Evil: 1", "a header stays one line");

        let r = Channel::Webhook { url: "https://example.com/hook".into() }.request(&m);
        assert_eq!((body(&r)["host"].as_str(), body(&r)["title"].as_str()), (Some("web-1"), Some("web-1: 1 new finding")));
    }

    #[test]
    fn test_curl_config() {
        let config = config(&[("silent", String::new()), ("data-raw", "{\"a\":\"b\\n\"}\nnext\tline".into())]);
        assert_eq!(config, "silent\ndata-raw = \"{\\\"a\\\":\\\"b\\\\n\\\"}\\nnext\\tline\"\n");
        // curl reads back exactly what was meant
        if util::exec("command -v curl", false, false).0 {
            return eprintln!("skipped: curl is not installed here");
        }
        let dir = crate::temp::TempDir::new().unwrap();
        let file = dir.path().join("in");
        let text = "a \"quoted\" \\ text\nwith $HOME, `x` and ünïcode";
        std::fs::write(&file, text).unwrap();
        let out = run_curl(&[("url", format!("file://{}", file.display()))]).unwrap();
        assert_eq!(out, text);
        let written = dir.path().join("out \"1\"");
        run_curl(&[("url", format!("file://{}", file.display())), ("output", written.to_string_lossy().to_string())]).unwrap();
        assert_eq!(std::fs::read_to_string(written).unwrap(), text);
        assert!(run_curl(&[("url", "file:///nonexistent/sq".into())]).is_err());
    }

    /// Answers one HTTP call with `status` and gives back what was asked.
    fn answer_once(status: &'static str, body: &'static str) -> (u16, std::thread::JoinHandle<String>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let (mut got, mut part) = (Vec::new(), [0u8; 4096]);
            loop {
                let n = stream.read(&mut part).unwrap();
                got.extend_from_slice(&part[..n]);
                let text = String::from_utf8_lossy(&got).to_string();
                let Some((head, sent)) = text.split_once("\r\n\r\n") else { continue };
                let length = head.lines().find_map(|l| l.to_lowercase().strip_prefix("content-length: ").map(str::to_string));
                if n == 0 || sent.len() >= length.and_then(|l| l.parse().ok()).unwrap_or(0) {
                    break;
                }
            }
            let reply = format!("HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", status, body.len(), body);
            stream.write_all(reply.as_bytes()).unwrap();
            String::from_utf8_lossy(&got).to_string()
        });
        (port, server)
    }

    #[test]
    fn test_delivery() {
        if util::exec("command -v curl", false, false).0 {
            return eprintln!("skipped: curl is not installed here");
        }
        let (port, server) = answer_once("200 OK", "ok");
        let m = message();
        Channel::Webhook { url: format!("http://127.0.0.1:{}/hook?x=1", port) }.send(&m).unwrap();
        let (head, body) = server.join().unwrap().split_once("\r\n\r\n").map(|(h, b)| (h.to_string(), b.to_string())).unwrap();
        assert!(head.starts_with("POST /hook?x=1 HTTP/1.1\r\n") && head.contains("Content-Type: application/json"), "{}", head);
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["text"], m.text);

        // an access token as the password of a login without a name
        let (port, server) = answer_once("200 OK", "{}");
        Channel::Ntfy { url: format!("http://:tk_1@127.0.0.1:{}/topic", port) }.send(&m).unwrap();
        let got = server.join().unwrap();
        assert!(got.contains("Authorization: Basic OnRrXzE=\r\n") && got.contains("Priority: high\r\n"), "{}", got);
        assert!(got.ends_with(&m.text), "{}", got);

        // refused: said without the secret address, also when the server repeats it
        let (port, server) = answer_once("403 Forbidden", "invalid_token");
        let url = format!("http://127.0.0.1:{}/sekret", port);
        assert_eq!(Channel::Slack { url }.send(&m), Err("slack: HTTP 403: invalid_token".to_string()));
        server.join().unwrap();
        let (port, server) = answer_once("204 No Content", "");
        assert_eq!(ping(&format!("http://127.0.0.1:{}/beat", port)), Ok(()));
        assert!(server.join().unwrap().starts_with("GET /beat "));
        // nobody there
        let failed = Channel::Discord { url: format!("http://127.0.0.1:{}/sekret", port) }.send(&m).unwrap_err();
        assert!(failed.starts_with("discord: curl: (7) ") && !failed.contains("sekret"), "{}", failed);
    }

    #[test]
    fn test_errors_hold_no_secret() {
        assert_eq!(refused(401, r#"{"ok":false,"error_code":401,"description":"Unauthorized"}"#, &[]), "HTTP 401: Unauthorized");
        assert_eq!(refused(404, "no_service\nmore", &[]), "HTTP 404: no_service");
        assert_eq!(refused(500, "", &[]), "HTTP 500");
        // servers repeat the path they were asked for, whole or in part
        let hook = "https://ops:s3cret@n8n.example.com/webhook/4f1c2d3e-1111-2222?key=topkey&n=5";
        for (said, shown) in [
            ("Cannot POST /webhook/4f1c2d3e-1111-2222?key=topkey&n=5", "Cannot POST ***"),
            ("Cannot POST /webhook/4f1c2d3e-1111-2222", "Cannot POST ***"),
            (
                r#"{"message":"The requested webhook \"POST 4f1c2d3e-1111-2222\" is not registered."}"#,
                "The requested webhook \"POST ***\" is not registered.",
            ),
            (r#"no route: \/webhook\/4f1c2d3e-1111-2222"#, "no route: ***"),
            ("key topkey of ops:s3cret is wrong, s3cret", "key *** of *** is wrong, ***"),
        ] {
            assert_eq!(refused(404, said, &[hook]), format!("HTTP 404: {}", shown), "{}", said);
        }
        let long = format!("{} /webhook/4f1c2d3e-1111-2222", "x".repeat(185));
        assert!(!refused(404, &long, &[hook]).contains("4f1c"), "not half of it either");
        assert_eq!(refused(404, "unknown topic: my-topic", &["https://ntfy.sh/my-topic"]), "HTTP 404: unknown topic: ***");
        assert_eq!(refused(404, "Not found: /x", &["https://example.com/x"]), "HTTP 404: Not found: /x", "too short to be one");
        let said = "curl: (60) SSL certificate problem: self-signed certificate\nMore details here: https://curl.se/docs/sslcerts.html\n\n\
                    curl failed to verify the legitimacy of the server. To learn more about this situation and\n\
                    how to fix it, please visit the webpage mentioned above.\n";
        assert_eq!(curl_error(said), "curl: (60) SSL certificate problem: self-signed certificate");
        assert_eq!(curl_error("sh: 1: curl: not found\n"), "sh: 1: curl: not found");
        let c = Channel::Telegram { token: "12:ab".into(), chat: "5".into() };
        assert_eq!(
            without_secrets("could not reach https://api.telegram.org/bot12:ab/x", &c.secrets()),
            "could not reach https://api.telegram.org/bot***/x"
        );
        assert!(!c.label().contains("12:ab"));
        let c = Channel::Slack { url: "https://hooks.slack.com/services/T0/B0/secret".into() };
        assert_eq!(c.label(), "slack (https://hooks.slack.com/…)");
        assert_eq!(mask_url("https://user:pw@example.com?token=1"), "https://example.com/…");
        assert!(is_inside("10.0.0.5:25") && is_inside("u:p@[::1]:25") && is_inside("localhost") && !is_inside("smtp.example.com:587"));
    }

    #[test]
    fn test_check_url() {
        for ok in ["https://ntfy.sh/x", "http://10.0.0.5:8080/hook", "http://localhost/x", "http://[::1]:80/x", "http://127.0.0.1/x"] {
            assert_eq!(check_url(ok).as_deref(), Ok(ok));
        }
        for bad in [
            "ntfy.sh/x",
            "http://ntfy.sh/x",
            "http://203.0.113.5/x",
            "ftp://x/y",
            "https://",
            "https://a b/c",
            "file:///etc/passwd",
            "http://10.evil.com/",
        ] {
            assert!(check_url(bad).is_err(), "{}", bad);
        }
    }

    #[test]
    fn test_mail() {
        assert_eq!(own_name("web-1\n", "sq@example.com"), "web-1.example.com");
        assert_eq!((own_name("web.example.org\n", "sq@example.com"), own_name("", "")), ("web.example.org".to_string(), String::new()));
        assert_eq!(check_mail_server("smtp.example.com").as_deref(), Ok("smtps://smtp.example.com:465"));
        assert_eq!(check_mail_server("smtp://smtp.example.com").as_deref(), Ok("smtp://smtp.example.com:587"));
        assert_eq!(check_mail_server("smtps://smtp.example.com:2465/").as_deref(), Ok("smtps://smtp.example.com:2465"));
        assert_eq!(check_mail_server("local").as_deref(), Ok("local"));
        assert!(check_mail_server("https://x").is_err() && check_mail_server("").is_err() && check_mail_server("a b").is_err());
        assert_eq!(check_mail_address("Andy <andy@example.com>, b@example.com").as_deref(), Ok("Andy <andy@example.com>, b@example.com"));
        for bad in ["", "andy", "@x", "a@", "a b@c", "a@b@c", "a@b\r\nBcc: c@d", "-t@x"] {
            assert!(check_mail_address(bad).is_err(), "{}", bad);
        }

        let mail = Channel::Mail {
            server: "local".into(),
            user: String::new(),
            password: String::new(),
            from: "sq <sq@example.com>".into(),
            to: "andy@example.com".into(),
        };
        let text = mail.mail_text(&Message { title: "web-1: ✗".into(), ..message() });
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(head.contains("Subject: =?UTF-8?B?") && head.contains("To: andy@example.com"));
        assert!(text.lines().all(|l| l.len() <= 78));
        let raw = base64::engine::general_purpose::STANDARD.decode(body.replace("\r\n", "")).unwrap();
        assert_eq!(String::from_utf8(raw).unwrap(), message().text);
        assert_eq!(mail_date(1_798_149_300), "Thu, 24 Dec 2026 21:55:00 +0000");
        assert_eq!(bare_address("sq <sq@example.com>"), "sq@example.com");
    }

    #[test]
    fn test_cut() {
        assert_eq!(cut("short", 100), "short");
        let long: String = (0..100).map(|i| format!("line {}\n", i)).collect();
        let out = cut(&long, 200);
        assert!(out.len() <= 200 && out.starts_with("line 0\n") && out.ends_with("… more: sq linux review"), "{}", out);
        let out = cut(&"ü".repeat(500), 101);
        assert!(out.len() <= 101 && out.starts_with("üü") && out.ends_with("ü\n… more: sq linux review"), "{}", out);
    }

    /// Everybody on a server can make files with long names, as many as they like.
    #[test]
    fn test_no_message_is_too_long_for_its_service() {
        let item = |i: usize| json!({ "id": format!("intrusion:new-file:{}", i), "level": "warn", "message": "\u{1F600}\"\\".repeat(60) });
        let list = |n: usize| (0..n).map(item).collect::<Vec<Value>>();
        let m = Message {
            title: "web-1: 900 new findings".into(),
            text: (0..900).map(|i| format!("⚠ intrusion: {} {}\n", i, "\u{1F600}".repeat(60))).collect(),
            urgent: false,
            data: json!({ "host": "web-1", "new": list(800), "worse": list(0), "gone": list(100), "still_open": 7 }),
        };
        let url = || "https://example.com/x".to_string();
        let data = |c: Channel| c.request(&m).into_iter().find(|(name, _)| *name == "data-raw").unwrap().1;
        assert!((3_000..=4_000).contains(&data(Channel::Ntfy { url: url() }).len()));
        let telegram: Value = serde_json::from_str(&data(Channel::Telegram { token: "1:a".into(), chat: "5".into() })).unwrap();
        assert!(telegram["text"].as_str().unwrap().encode_utf16().count() <= 4_096);
        let discord: Value = serde_json::from_str(&data(Channel::Discord { url: url() })).unwrap();
        assert!(discord["content"].as_str().unwrap().encode_utf16().count() <= 2_000);
        let body = data(Channel::Webhook { url: url() });
        assert!(quoted(&body).len() < 100_000, "{}", quoted(&body).len());
        let body: Value = serde_json::from_str(&body).unwrap();
        let count = |name: &str| body[name].as_array().unwrap().len();
        // the ones that are open come first
        assert!(count("new") > 50 && count("gone") == 0 && count("worse") == 0, "{}", count("new"));
        assert_eq!((body["left_out"].as_u64(), body["still_open"].as_u64()), (Some(900 - count("new") as u64), Some(7)));
        assert!(body["text"].as_str().unwrap().ends_with("… more: sq linux review"));
        // nothing is left out of a short one
        let short = with_room(json!({ "new": list(3), "gone": list(2) }), LISTS_AT_MOST);
        assert_eq!(short, json!({ "new": list(3), "gone": list(2) }));
        // what came and went while no message could be sent is not without a limit either
        let missed = with_room(json!({ "new": list(3), "worse": list(0), "missed": list(800), "gone": list(5) }), LISTS_AT_MOST);
        let count = |name: &str| missed[name].as_array().unwrap().len();
        assert!(count("new") == 3 && count("missed") > 50 && count("gone") == 0, "{}", count("missed"));
        assert_eq!(missed["left_out"].as_u64(), Some(805 - count("missed") as u64));
    }

    #[test]
    fn test_parse_chats() {
        let reply = r#"{"ok":true,"result":[
            {"update_id":1,"message":{"chat":{"id":5,"first_name":"Andy","type":"private"}}},
            {"update_id":2,"my_chat_member":{"chat":{"id":-100123,"title":"ops","type":"group"}}},
            {"update_id":3,"message":{"chat":{"id":5,"first_name":"Andy","type":"private"}}},
            {"update_id":4,"poll":{}}]}"#;
        assert_eq!(
            parse_chats(reply),
            [("5".to_string(), "Andy (private)".to_string()), ("-100123".to_string(), "ops (group)".to_string())]
        );
        assert!(parse_chats("<html>").is_empty());
    }
}
