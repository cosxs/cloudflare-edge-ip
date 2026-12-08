//! The program itself, started the way CI starts it: whatever happens, the value of
//! `CF_BOCE_DOMAIN` is not in what it prints.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::process::{Command, Output};

use cloudflare_edge_ip::secret;
use common::{DOMAIN, assert_no_domain};

fn program(domain: Option<&str>) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_cloudflare-edge-ip"));
    command.current_dir(dir.path()).env_remove("CF_BOCE_DOMAIN").env("RUST_LOG", "trace");
    if let Some(domain) = domain {
        command.env("CF_BOCE_DOMAIN", domain);
    }
    let output = command.output().unwrap();
    // Nothing may be left behind either.
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    output
}

fn printed(output: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr))
}

#[test]
fn a_missing_domain_is_reported() {
    // CI passes a secret that does not exist as an empty value.
    for value in [None, Some("")] {
        let output = program(value);
        assert!(!output.status.success());
        assert!(printed(&output).contains("CF_BOCE_DOMAIN is not set"), "{}", printed(&output));
    }
}

#[test]
fn a_value_that_is_not_a_host_name_is_refused_without_being_printed() {
    // What a wrong secret may look like: a URL, a name with a path, a name with a space.
    for value in [format!("https://{DOMAIN}/cdn-cgi/trace"), format!("{DOMAIN}/"), format!("{DOMAIN} x")] {
        let output = program(Some(&value));
        assert!(!output.status.success());
        let printed = printed(&output);
        assert!(printed.contains("CF_BOCE_DOMAIN is not a host name"), "{printed}");
        assert_no_domain("the output", &printed);
    }
}

/// Not a test of its own: `a_panic_does_not_print_its_message` runs it in a child process.
#[test]
#[ignore = "panics on purpose"]
fn panic_with_the_domain_in_the_message() {
    secret::install_panic_hook();
    panic!("no route to {DOMAIN}");
}

#[test]
fn a_panic_does_not_print_its_message() {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "panic_with_the_domain_in_the_message",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let printed = printed(&output);
    assert!(printed.contains("panicked at tests/secrecy.rs:"), "{printed}");
    assert!(printed.contains("(message withheld)"), "{printed}");
    assert_no_domain("the output", &printed);
}
