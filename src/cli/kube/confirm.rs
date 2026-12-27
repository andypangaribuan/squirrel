/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (andypangaribuan@treasury.id)
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! The question before something is stopped or removed. It names the cluster, because the usual mistake is not the command
//! but where it goes. Same rules as `sq linux`: only `y` / `yes` goes on, `-y` skips it, no terminal means no answer.

use crate::{color, util::KubeTarget};
use std::io::{self, IsTerminal, Write};

pub(super) fn has_terminal() -> bool {
    io::stdin().is_terminal()
}

/// Ends the run when a question will come up that nobody can answer. Called first, before anything is read or looked up.
pub(super) fn require_terminal_or_yes(command: &str, yes: bool) {
    if !yes && !has_terminal() {
        eprintln!(
            "{} '{}' asks for a confirmation, but stdin is not a terminal: add -y to run it without the question",
            color::bold_red("Error:"),
            command
        );
        std::process::exit(1);
    }
}

pub(super) struct Question<'a> {
    pub(super) target: &'a KubeTarget,
    pub(super) namespace: &'a str,
    pub(super) app: &'a str,
    /// What will happen, in words.
    pub(super) action: &'a str,
}

fn describe(question: &Question) -> String {
    let or = |value: &str, otherwise: &str| if value.is_empty() { otherwise.to_string() } else { value.to_string() };
    let mut lines = vec![("cluster", or(&question.target.context, "no context is set, kubectl decides"))];
    if !question.target.container.is_empty() {
        lines.push(("through", format!("the container {}", question.target.container)));
    }
    lines.push(("namespace", or(question.namespace, "not named, kubectl decides")));
    lines.push(("app", question.app.to_string()));
    lines.push(("action", question.action.to_string()));
    lines.iter().map(|(name, value)| format!("  {:<9}  {}\n", name, value)).collect()
}

/// True when the user agrees. On stderr, so that the question is seen when the output goes to a file or a pipe.
pub(super) fn go_on(question: &Question) -> bool {
    eprint!("{}{} [y/N]: ", describe(question), color::bold_red("go on?"));
    let _ = io::stderr().flush();
    let mut answer = String::new();
    let read = io::stdin().read_line(&mut answer);
    if !matches!(read, Ok(n) if n > 0) {
        eprintln!();
    }
    if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        return true;
    }
    eprintln!("{}", color::gray("cancelled: nothing changed"));
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_question_names_where_and_what() {
        let target = KubeTarget { context: "demo-cluster".to_string(), container: "sdk".to_string(), ..KubeTarget::default() };
        let text = describe(&Question { target: &target, namespace: "prod", app: "demo-api", action: "scale deploy/demo-api to 0" });
        assert_eq!(
            text,
            "  cluster    demo-cluster\n  through    the container sdk\n  namespace  prod\n  app        demo-api\n  action     scale deploy/demo-api to 0\n"
        );
        let nothing_set = describe(&Question { target: &KubeTarget::default(), namespace: "", app: "demo-api", action: "x" });
        assert!(nothing_set.contains("cluster    no context is set") && nothing_set.contains("namespace  not named"), "{}", nothing_set);
        assert!(!nothing_set.contains("through"));
    }
}
