//! WindBro entry point: GUI, elevated helper mode, and CLI self-test.

#![cfg_attr(
    all(windows, not(debug_assertions)),
    windows_subsystem = "windows"
)]

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("--version" | "-V") => {
            println!("WindBro {}", windbro::VERSION);
            println!("sing-box {}", windbro::ipc::SING_BOX_VERSION);
            ExitCode::SUCCESS
        }
        Some("--self-test") => match windbro::self_test() {
            Ok(report) => {
                println!("{report}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("self-test failed: {error}");
                ExitCode::FAILURE
            }
        },
        Some("--helper") => {
            let Some(pipe_name) = args.get(2) else {
                eprintln!("usage: WindBro --helper <pipe-name>");
                return ExitCode::FAILURE;
            };
            match windbro::helper::run_helper(pipe_name) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("helper failed: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("--help" | "-h") => {
            println!("WindBro {}", windbro::VERSION);
            println!("Usage: WindBro [--version] [--self-test]");
            ExitCode::SUCCESS
        }
        _ => {
            match windbro::platform::acquire_single_instance() {
                Ok(true) => {}
                Ok(false) => return ExitCode::SUCCESS,
                Err(_) => {}
            }
            #[cfg(feature = "gui")]
            windbro::ui::launch();
            #[cfg(not(feature = "gui"))]
            println!("WindBro {} (built without GUI)", windbro::VERSION);
            ExitCode::SUCCESS
        }
    }
}
