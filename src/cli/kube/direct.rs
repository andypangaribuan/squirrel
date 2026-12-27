/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (andypangaribuan@treasury.id)
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use super::{args, help, pod_actions, target};
use crate::{color, util};

// command: sq kube pods
pub(super) fn cli_kube_pods(args: &[String]) {
    if args::wants_help(args) {
        let options = color::bold_green("options:");
        util::print(format!(
            r#"
info : show pods information
usage: sq kube pods {{deploy-name|ssv}}

{options}
  -n, --namespace            [+value] deploy namespace
  -w, --watch                stream every second
      --context              [+value] use this context instead of the active one
      --kubeconfig-path      [+value] path to kubeconfig file
      --cloud-sdk-container  [+value] cloud sdk container name"#
        ));
        return;
    }

    let typed =
        args::parse_pods_args(args).unwrap_or_else(|e| help::fail(&format!("{}\nrun 'sq kube pods --help' for more information", e)));
    if !typed.namespace.is_empty() {
        help::validate_kube_ident("namespace", &typed.namespace);
    }
    for name in &typed.deploy_names {
        help::validate_kube_ident("deployment name", name);
    }

    let wanted = target::Wanted {
        container: &typed.container,
        kubeconfig_path: &typed.kubeconfig_path,
        context: &typed.context,
        ..target::Wanted::default()
    };
    let target = target::resolve(&wanted).unwrap_or_else(|e| help::fail(&e));
    if typed.watch {
        pod_actions::watch_pods(&typed.namespace, &typed.deploy_names, &target);
    } else {
        println!("{}", pod_actions::exec_kube_pods(&typed.namespace, &typed.deploy_names, &target));
    }
}
