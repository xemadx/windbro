//! WindBro entry point: GUI, elevated helper mode, and CLI self-test.

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#![allow(clippy::print_stdout, clippy::print_stderr, unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    // Release builds use the Windows subsystem (no console window for the
    // GUI); attach to the parent console so CLI modes still print.
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Console::{ATTACH_PARENT_PROCESS, AttachConsole};
        // SAFETY: attaching to the parent process console, if any.
        unsafe { AttachConsole(ATTACH_PARENT_PROCESS) };
    }
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("--version" | "-V") => {
            println!("Badban {}", windbro::VERSION);
            println!("sing-box {}", windbro::ipc::SING_BOX_VERSION);
            println!("aether {}", windbro::aether::AETHER_VERSION);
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
        Some("--demo") => {
            // CI screenshot scenes (fake data, no network/credentials).
            // Only compiled with the `demo` feature, never in releases.
            #[cfg(all(feature = "demo", feature = "gui"))]
            {
                let scene = args.get(2).map_or("login", String::as_str).to_owned();
                windbro::ui::launch_demo(scene);
            }
            ExitCode::SUCCESS
        }
        Some("--aether-probe") => {
            // CI protocol probe; demo feature only, never in releases.
            #[cfg(feature = "demo")]
            {
                match windbro::probe_cli::run(&args[2..]) {
                    Ok(report) => {
                        println!("{report}");
                        ExitCode::SUCCESS
                    }
                    Err(error) => {
                        eprintln!("aether probe failed: {error}");
                        ExitCode::FAILURE
                    }
                }
            }
            #[cfg(not(feature = "demo"))]
            {
                eprintln!("--aether-probe is only available in demo builds");
                ExitCode::FAILURE
            }
        }
        Some("--helper-request") => {
            // CI hard-death test client; demo feature only.
            #[cfg(feature = "demo")]
            {
                let (Some(pipe_name), Some(request_json)) = (args.get(2), args.get(3)) else {
                    eprintln!("usage: Badban --helper-request <pipe-name> <json>");
                    return ExitCode::FAILURE;
                };
                match windbro::platform::helper_request_cli(pipe_name, request_json) {
                    Ok(response) => {
                        println!("{response}");
                        ExitCode::SUCCESS
                    }
                    Err(error) => {
                        eprintln!("helper request failed: {error}");
                        ExitCode::FAILURE
                    }
                }
            }
            #[cfg(not(feature = "demo"))]
            {
                eprintln!("--helper-request is only available in demo builds");
                ExitCode::FAILURE
            }
        }
        Some("--helper") => {
            let Some(pipe_name) = args.get(2) else {
                eprintln!("usage: Badban --helper <pipe-name> [parent-pid]");
                return ExitCode::FAILURE;
            };
            let parent_pid = args.get(3).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
            match windbro::helper::run_helper(pipe_name, parent_pid) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("helper failed: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("--help" | "-h") => {
            println!("Badban {}", windbro::VERSION);
            println!("Usage: Badban [--version] [--self-test]");
            ExitCode::SUCCESS
        }
        _ => {
            if matches!(windbro::platform::acquire_single_instance(), Ok(false)) {
                return ExitCode::SUCCESS;
            }
            #[cfg(feature = "gui")]
            windbro::ui::launch();
            #[cfg(not(feature = "gui"))]
            println!("Badban {} (built without GUI)", windbro::VERSION);
            ExitCode::SUCCESS
        }
    }
}
