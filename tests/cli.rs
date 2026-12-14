//! Native mjkb executable smoke tests.

use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_mjkb"))
        .args(args)
        .output()
        .expect("launch mjkb executable")
}

#[test]
fn help_lists_core_file_commands() {
    let output = run(&["--help"]);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("encrypt"));
    assert!(stdout.contains("decrypt"));
    assert!(stdout.contains("migrate"));
    assert!(stdout.contains("inspect"));
    assert!(stdout.contains("validate"));
}

#[test]
fn migrate_help_exposes_source_target_and_output_controls() {
    let output = run(&["migrate", "--help"]);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("--source-key"));
    assert!(stdout.contains("--target-key"));
    assert!(stdout.contains("--target-format"));
    assert!(stdout.contains("--recipient"));
    assert!(stdout.contains("--overwrite"));
    assert!(stdout.contains("--passphrase-stdin"));
}

#[test]
fn version_is_available_without_an_account_or_passphrase() {
    let output = run(&["--version"]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("mjkb"));
}

#[test]
fn unsupported_command_uses_usage_exit_code() {
    let output = run(&["not-a-command"]);
    assert_eq!(output.status.code(), Some(2));
}
