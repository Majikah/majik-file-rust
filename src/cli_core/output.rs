//! Human and machine-readable CLI output.

use std::io::{self, Write};

use serde_json::Value;

use super::errors::CliError;
use super::types::CliResult;

pub fn print_json_result(result: &CliResult) {
    match serde_json::to_string_pretty(result) {
        Ok(value) => println!("{value}"),
        Err(error) => {
            eprintln!("mjkb: unable to serialize JSON result: {error}");
            std::process::exit(1);
        }
    }
}

pub fn print_result(result: &CliResult) {
    println!(
        "{}  {}: {}",
        if result.ok { "OK" } else { "FAILED" },
        result.command,
        result.message
    );
    if let Some(data) = &result.data {
        if let Some(object) = data.as_object() {
            for (key, value) in object {
                println!("  {key}: {}", display_value(value));
            }
        } else {
            println!("{}", display_value(data));
        }
    }
}

fn display_value(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        _ => serde_json::to_string(value).unwrap_or_else(|_| "<unavailable>".to_string()),
    }
}

pub fn print_failure(error: &CliError, json: bool) {
    if json {
        let value = serde_json::json!({
            "ok": false,
            "error": { "kind": format!("{:?}", error.kind).to_lowercase(), "message": error.message },
            "exitCode": error.exit_code()
        });
        let _ = writeln!(
            io::stderr(),
            "{}",
            serde_json::to_string(&value).unwrap_or_default()
        );
    } else {
        eprintln!("mjkb: {}", error.message);
    }
}
