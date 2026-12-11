//! 统一开发命令入口：`cargo xtask <task>`
//!
//! 可用任务：
//! - `check`     本地门禁：fmt + clippy + test
//! - `fmt`       格式化
//! - `test`      跑测试
//! - `test-e2e`  端到端互传测试
//! - `doctor`    打印环境信息

use std::process::{Command, ExitCode};

fn run(program: &str, args: &[&str]) -> bool {
    println!("$ {program} {}", args.join(" "));
    match Command::new(program).args(args).status() {
        Ok(s) if s.success() => true,
        Ok(s) => {
            eprintln!("-> exited with {s}");
            false
        }
        Err(e) => {
            eprintln!("-> failed to run: {e}");
            false
        }
    }
}

fn main() -> ExitCode {
    let task = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "check".to_string());

    let ok = match task.as_str() {
        "check" => {
            run("cargo", &["fmt", "--all", "--check"])
                && run(
                    "cargo",
                    &[
                        "clippy",
                        "--workspace",
                        "--all-targets",
                        "--",
                        "-D",
                        "warnings",
                    ],
                )
                && run("cargo", &["test", "--workspace"])
        }
        "fmt" => run("cargo", &["fmt", "--all"]),
        "test" => run("cargo", &["test", "--workspace"]),
        "test-e2e" => run("cargo", &["test", "-p", "lingxi_core", "--test", "e2e"]),
        "doctor" => {
            run("rustc", &["--version"]);
            run("cargo", &["--version"]);
            let _ = Command::new("cmd")
                .args(["/C", "netstat -ano | findstr :53317"])
                .status();
            true
        }
        other => {
            eprintln!("unknown task: {other}");
            eprintln!("available: check | fmt | test | test-e2e | doctor");
            false
        }
    };

    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
