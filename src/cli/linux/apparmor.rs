/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! AppArmor state, read for `sq linux sysctl` (is the confinement layer on?) and `sq linux docker` (do containers
//! get it?). Not a topic of its own, and nothing here is written.
//!
//! AppArmor is the access control layer of Debian and Ubuntu: a profile lists what one program may read, write and
//! run, and the kernel refuses everything else, for root too. A program that is taken over stays inside its profile.
//! Debian switches it on by default (since Debian 10), and Docker puts every container under its `docker-default`
//! profile when the host has it. It is off when the kernel command line says so (`apparmor=0`, some VPS images), when
//! the kernel was built without it (a provider's own kernel), and it does nothing when no profile is loaded (the
//! `apparmor` package is missing).

use super::sys::{self, Finding};
use crate::color;
use std::path::Path;

const ENABLED: &str = "/sys/module/apparmor/parameters/enabled";
const PROFILES: &str = "/sys/kernel/security/apparmor/profiles";
const SELINUX: &str = "/sys/fs/selinux/enforce";
const WHAT: &str = "what it is: the layer that limits what each confined program, and every Docker container, may touch, also after \
                    it was taken over";

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AppArmor {
    /// The kernel was built with AppArmor (its parameters exist under /sys/module).
    pub in_kernel: bool,
    /// It is switched on (`Y`).
    pub enabled: bool,
    /// Loaded profiles as (enforced, complain: they only log); `None` when the list needs root.
    pub profiles: Option<(usize, usize)>,
    /// `apparmor_parser` is installed (package apparmor): without it no profile gets loaded, and Docker skips AppArmor.
    pub parser: bool,
    /// `apparmor.service` is enabled: it loads the profiles at boot.
    pub service_enabled: bool,
    /// The word on the kernel command line that switches it off: `apparmor=0`, `security=selinux`, `lsm=…`.
    pub cmdline_off: Option<String>,
    /// SELinux does the job on this system.
    pub selinux: bool,
    /// Container guest (docker, lxc, …): the host's kernel and the host's profiles decide.
    pub container: Option<String>,
}

/// `/sys/kernel/security/apparmor/profiles` (`docker-default (enforce)`, `/usr/sbin/chronyd (complain)`, one per line)
/// → (enforced, complain). Other modes (`unconfined`, `kill`, `prompt`) are not counted.
pub fn parse_profiles(out: &str) -> (usize, usize) {
    let count = |mode: &str| out.lines().filter(|l| l.trim_end().ends_with(mode)).count();
    (count("(enforce)"), count("(complain)"))
}

/// The word in `/proc/cmdline` that keeps AppArmor off: `apparmor=0`, a `security=` that names another module, or an
/// `lsm=` list without it.
pub fn cmdline_off(cmdline: &str) -> Option<String> {
    cmdline
        .split_whitespace()
        .find(|w| match w.split_once('=') {
            Some(("apparmor", v)) => matches!(v, "0" | "n" | "N" | "off"),
            Some(("security", v)) => v != "apparmor",
            Some(("lsm", v)) => !v.split(',').any(|m| m == "apparmor"),
            _ => false,
        })
        .map(String::from)
}

/// AppArmor is on in the running kernel (no root needed).
pub fn kernel_enabled() -> bool {
    std::fs::read_to_string(ENABLED).is_ok_and(|v| v.trim() == "Y")
}

pub fn load() -> AppArmor {
    let flag = std::fs::read_to_string(ENABLED).ok();
    let enabled = flag.as_deref().is_some_and(|v| v.trim() == "Y");
    AppArmor {
        in_kernel: flag.is_some(),
        enabled,
        profiles: if enabled { sys::exec_root_noninteractive(&format!("cat {}", PROFILES)).map(|o| parse_profiles(&o)) } else { None },
        parser: sys::command_exists("apparmor_parser"),
        service_enabled: sys::unit_enabled("apparmor"),
        cmdline_off: std::fs::read_to_string("/proc/cmdline").ok().and_then(|c| cmdline_off(&c)),
        selinux: Path::new(SELINUX).exists(),
        container: sys::container_guest(),
    }
}

/// The value of the `AppArmor` row in `sq linux sysctl`.
pub fn label(a: &AppArmor) -> String {
    if let Some(kind) = &a.container {
        return color::gray(&format!("the host's to set ({} container)", kind));
    }
    if a.enabled {
        return match a.profiles {
            Some((0, 0)) => format!("{} {}", color::yellow("on, but no profile is loaded"), color::gray("(nothing is confined)")),
            Some((enforce, 0)) => format!("{} {}", color::green("on"), color::gray(&format!("· {} profiles enforced", enforce))),
            Some((enforce, complain)) => format!(
                "{} {}",
                color::green("on"),
                color::gray(&format!("· {} profiles enforced, {} only log (complain mode)", enforce, complain))
            ),
            None => format!("{} {}", color::green("on"), color::gray("· the profile list needs root")),
        };
    }
    if a.selinux {
        return color::gray("off (SELinux is used instead)");
    }
    match (&a.cmdline_off, a.in_kernel) {
        (Some(word), _) => color::yellow(&format!("off (kernel command line: {})", word)),
        (None, true) => color::yellow("off"),
        (None, false) => color::yellow("not in this kernel"),
    }
}

pub fn review(a: &AppArmor) -> Vec<Finding> {
    if let Some(kind) = &a.container {
        return vec![sys::info(format!("AppArmor: {} container, the host's kernel and profiles decide (not checked)", kind))];
    }
    if a.enabled {
        return vec![match a.profiles {
            Some((0, complain)) => no_profiles(a, complain),
            Some((enforce, 0)) => sys::ok(format!("AppArmor is on: {} profiles enforced", enforce)),
            Some((enforce, complain)) => {
                sys::ok(format!("AppArmor is on: {} profiles enforced, {} only log (complain mode)", enforce, complain))
            }
            // on in the kernel says nothing about what it does: without a profile nothing is confined
            None => sys::unchecked("AppArmor is on in the kernel; which profiles are loaded was not checked (needs root)"),
        }];
    }
    if a.selinux {
        return vec![sys::info("AppArmor is off: SELinux confines programs on this system instead")];
    }
    let nothing = "no program and no container is confined";
    let apply = format!("{} && {}", sys::sudo("update-grub"), sys::sudo("reboot"));
    vec![match (&a.cmdline_off, a.in_kernel) {
        (Some(word), _) => {
            sys::warn("apparmor-off", format!("AppArmor is switched off on the kernel command line ({}): {}", word, nothing)).with_details(
                vec![
                    color::gray(WHAT),
                    color::gray(&format!(
                        "to switch it on: remove {} from the line that starts with GRUB_CMDLINE_LINUX in /etc/default/grub (or in a \
                         file under /etc/default/grub.d/), then: {}",
                        word, apply
                    )),
                    color::gray("breaks: rarely anything; when a profile blocks a program, the kernel log says apparmor=\"DENIED\""),
                ],
            )
        }
        (None, true) => sys::warn("apparmor-off", format!("AppArmor is off in this kernel: {}", nothing)).with_details(vec![
            color::gray(WHAT),
            color::gray("Debian's own kernels switch it on by default: this one (uname -r) leaves it off unless it is asked for"),
            color::gray(&format!(
                "to switch it on: add  apparmor=1 security=apparmor  to the line that starts with GRUB_CMDLINE_LINUX in \
                 /etc/default/grub, then: {}",
                apply
            )),
        ]),
        (None, false) => {
            sys::warn("apparmor-not-in-kernel", format!("this kernel was built without AppArmor: {}", nothing)).with_details(vec![
                color::gray(WHAT),
                color::gray("Debian's own kernel (package linux-image-…) has it: a provider's or a custom kernel runs here (uname -r)"),
                color::gray("some providers let you boot the system's own kernel instead: a boot setting in their control panel"),
            ])
        }
    }]
}

/// On in the kernel, but nothing is loaded: say what is missing.
fn no_profiles(a: &AppArmor, complain: usize) -> Finding {
    if complain > 0 {
        return sys::warn(
            "apparmor-complain-only",
            format!("AppArmor is on, but all {} profiles only log (complain mode): nothing is blocked", complain),
        )
        .with_details(vec![color::gray(&format!("enforce one: {} (package apparmor-utils)", sys::sudo("aa-enforce <profile>")))]);
    }
    let warn = |message: &str| sys::warn("apparmor-no-profiles", message);
    let restart = color::gray(&format!(
        "Docker uses it after its next restart ({}), other programs after a reboot",
        sys::sudo("systemctl restart docker")
    ));
    if !a.parser {
        return warn("AppArmor is on in the kernel, but the apparmor package is missing: no profile is loaded, so nothing is confined")
            .with_details(vec![color::gray(WHAT), restart])
            .with_fix(&sys::apt_install_cmd(&["apparmor"]));
    }
    if !a.service_enabled {
        return warn("AppArmor is on, but apparmor.service is not enabled: no profile is loaded at boot, so nothing is confined")
            .with_details(vec![color::gray(WHAT), restart])
            .with_fix(&sys::sudo("systemctl enable --now apparmor"));
    }
    warn("AppArmor is on, but no profile is loaded: nothing is confined")
        .with_details(vec![color::gray(&format!("see why: {}", sys::sudo("systemctl status apparmor")))])
}

#[cfg(test)]
mod tests {
    use super::*;
    use sys::Level;

    fn on(profiles: Option<(usize, usize)>) -> AppArmor {
        AppArmor { in_kernel: true, enabled: true, profiles, parser: true, service_enabled: true, ..Default::default() }
    }

    #[test]
    fn test_parse_profiles_and_cmdline() {
        let out = "docker-default (enforce)\n/usr/sbin/chronyd (enforce)\nlsb_release (enforce)\n/usr/bin/man (complain)\n\
                   busybox (unconfined)\nnvidia_modprobe//kmod (enforce)\n";
        assert_eq!(parse_profiles(out), (4, 1));
        assert_eq!(parse_profiles(""), (0, 0));

        assert_eq!(cmdline_off("BOOT_IMAGE=/vmlinuz root=/dev/vda1 ro apparmor=0 quiet"), Some("apparmor=0".into()));
        assert_eq!(cmdline_off("root=/dev/vda1 security=selinux selinux=1"), Some("security=selinux".into()));
        assert_eq!(cmdline_off("root=/dev/vda1 lsm=landlock,lockdown,yama,integrity"), Some("lsm=landlock,lockdown,yama,integrity".into()));
        assert_eq!(cmdline_off("root=/dev/vda1 apparmor=1 security=apparmor lsm=lockdown,yama,apparmor"), None);
        assert_eq!(cmdline_off("BOOT_IMAGE=/vmlinuz-6.1.0-28-amd64 root=UUID=x ro console=tty0 console=ttyS0,115200"), None);
    }

    #[test]
    fn test_review_on() {
        let f = review(&on(Some((34, 0))));
        assert_eq!((f[0].level, f[0].message.as_str()), (Level::Ok, "AppArmor is on: 34 profiles enforced"));
        assert_eq!(review(&on(Some((34, 2))))[0].message, "AppArmor is on: 34 profiles enforced, 2 only log (complain mode)");
        // without root the profile list is closed: "on" alone does not say that anything is confined
        let f = review(&on(None));
        assert!(f[0].level == Level::Info && f[0].unchecked, "{:?}", f);
        assert!(f[0].message.contains("was not checked (needs root)"), "{:?}", f);
        assert!(label(&on(Some((34, 0)))).contains("34 profiles enforced"));
        assert!(label(&on(None)).contains("the profile list needs root"));
    }

    #[test]
    fn test_review_on_but_nothing_loaded() {
        // the kernel has it on, the userspace half is missing
        let mut a = on(Some((0, 0)));
        a.parser = false;
        let f = review(&a);
        assert_eq!(f[0].level, Level::Warn);
        assert!(f[0].message.contains("the apparmor package is missing"), "{:?}", f);
        assert!(f[0].fix.as_deref().unwrap_or("").contains("apt-get install -y apparmor"), "{:?}", f);
        assert!(f[0].details.iter().any(|d| d.contains(&sys::sudo("systemctl restart docker"))));
        assert_eq!(f[0].key, "apparmor-no-profiles");

        let mut a = on(Some((0, 0)));
        a.service_enabled = false;
        let f = review(&a);
        assert!(f[0].message.contains("apparmor.service is not enabled"));
        assert!(f[0].fix.as_deref().unwrap_or("").contains("systemctl enable --now apparmor"), "{:?}", f);
        assert_eq!(f[0].key, "apparmor-no-profiles", "the same problem, whatever the reason is");

        let f = review(&on(Some((0, 0))));
        assert_eq!((f[0].level, f[0].fix.as_deref()), (Level::Warn, None));
        assert!(f[0].details[0].contains("systemctl status apparmor"));
        assert!(label(&on(Some((0, 0)))).contains("no profile is loaded"));

        let f = review(&on(Some((0, 3))));
        assert!(f[0].level == Level::Warn && f[0].message.contains("all 3 profiles only log"), "{:?}", f);
        assert_eq!(f[0].key, "apparmor-complain-only");
    }

    #[test]
    fn test_review_off() {
        let off = AppArmor { in_kernel: true, cmdline_off: Some("apparmor=0".into()), ..Default::default() };
        let f = review(&off);
        assert_eq!(f[0].level, Level::Warn);
        assert!(f[0].message.starts_with("AppArmor is switched off on the kernel command line (apparmor=0)"));
        assert!(f[0].details.iter().any(|d| d.contains("remove apparmor=0 from the line that starts with GRUB_CMDLINE_LINUX")));
        assert!(f[0].details.iter().any(|d| d.contains("breaks:")));
        assert!(label(&off).contains("off (kernel command line: apparmor=0)"));
        assert_eq!(f[0].key, "apparmor-off");

        let f = review(&AppArmor { in_kernel: true, ..Default::default() });
        assert!(f[0].level == Level::Warn && f[0].message.starts_with("AppArmor is off in this kernel"));
        assert!(f[0].details.iter().any(|d| d.contains("apparmor=1 security=apparmor")) && f[0].fix.is_none());
        assert_eq!(f[0].key, "apparmor-off");
        let none = AppArmor::default();
        let f = review(&none);
        assert!(f[0].level == Level::Warn && f[0].message.starts_with("this kernel was built without AppArmor"));
        assert!(f[0].details.iter().any(|d| d.contains("boot the system's own kernel")) && f[0].fix.is_none());
        assert_eq!(f[0].key, "apparmor-not-in-kernel");
        assert!(label(&none).contains("not in this kernel"));

        // another layer does the job
        let f = review(&AppArmor { selinux: true, ..Default::default() });
        assert_eq!(f[0].level, Level::Info);
        assert!(label(&AppArmor { selinux: true, ..Default::default() }).contains("SELinux"));
    }

    #[test]
    fn test_review_in_a_container() {
        // the guest sees the host's kernel flag, on or off: neither is the guest's to judge
        for enabled in [true, false] {
            let a = AppArmor { in_kernel: enabled, enabled, container: Some("lxc".into()), ..Default::default() };
            let f = review(&a);
            assert_eq!(f.len(), 1);
            assert_eq!(f[0].level, Level::Info);
            assert!(f[0].message.starts_with("AppArmor: lxc container, the host's kernel and profiles decide"));
            assert!(label(&a).contains("the host's to set (lxc container)"));
        }
    }
}
