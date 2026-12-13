//! FS Routing Clamp
//!
//! A meta-grate that selectively routes syscalls to clamped grates based on a
//! path-prefix condition. Its handlers sit in front of the program and decide,
//! call by call, whether the clamped grates see it.
//!
//! Usage: fs-routing-clamp --prefix /tmp %{ imfs-grate strace-grate %} python

mod handlers;
mod helpers;

use grate_rs::clamp::{self, ClampBuilder};

use crate::helpers::FS_CALLS;

struct NamespaceConfig {
    /// The path prefix condition (e.g., "/tmp").
    prefix: String,
    /// Everything after `%{`: [clamped_grates..., "%}", program, args...].
    exec_chain: Vec<String>,
    /// Whether internal logging is enabled.
    log_enabled: bool,
}

/// Parse argv into a NamespaceConfig.
///
/// Expected syntax: fs-routing-clamp --prefix /tmp %{ imfs-grate strace-grate %} python
///
/// After parsing:
///   prefix = "/tmp"
///   exec_chain = ["imfs-grate", "strace-grate", "%}", "python"]
fn parse_argv(args: Vec<String>) -> Result<NamespaceConfig, String> {
    let mut prefix: Option<String> = None;
    let mut log_enabled = false;
    let mut i = 0;

    // Parse options before %{
    while i < args.len() {
        match args[i].as_str() {
            "--prefix" => {
                i += 1;
                if i >= args.len() {
                    return Err("--prefix requires an argument".into());
                }
                prefix = Some(args[i].clone());
                i += 1;
            }
            "--log" => {
                log_enabled = true;
                i += 1;
            }
            "%{" => {
                i += 1;
                break;
            }
            other => {
                // Check for --prefix=value syntax
                if let Some(val) = other.strip_prefix("--prefix=") {
                    prefix = Some(val.to_string());
                    i += 1;
                } else {
                    return Err(format!("unexpected argument: {}", other));
                }
            }
        }
    }

    let prefix = prefix.ok_or("--prefix is required")?;

    if i >= args.len() {
        return Err("missing %{ ... %} block".into());
    }

    // Everything from here is the clamped block, its %}, and the program.
    let exec_chain: Vec<String> = args[i..].to_vec();

    if !exec_chain.contains(&"%}".to_string()) {
        return Err("missing %} in command line".into());
    }

    Ok(NamespaceConfig {
        prefix,
        exec_chain,
        log_enabled,
    })
}

fn main() {
    // The clamp starts this binary again as the launcher of its program. That copy never
    // gets here.
    clamp::launch_if_requested();

    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.is_empty() {
        eprintln!(
            "Usage: fs-routing-clamp [--log] --prefix <path> %{{ <grates...> %}} <program> [args...]"
        );
        std::process::exit(1);
    }

    let config = match parse_argv(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("argument error: {}", e);
            std::process::exit(1);
        }
    };

    log!("prefix={}, exec_chain={:?}", config.prefix, config.exec_chain);

    helpers::init_globals(config.prefix, config.log_enabled);

    // Every call in FS_CALLS from the program comes to the clamp first.
    let mut builder = ClampBuilder::new()
        .on_start(handlers::program_start)
        .on_fork(handlers::program_fork)
        .on_exit(handlers::program_exit);
    for syscall_nr in FS_CALLS {
        if let Some(handler) = handlers::get_ns_handler(syscall_nr) {
            builder = builder.route(syscall_nr, handler);
        }
    }

    builder.run(config.exec_chain);
}
