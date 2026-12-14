//! Thin executable wrapper for the reusable native Majik File CLI.

fn main() -> std::process::ExitCode {
    majik_file::cli::main()
}
