mod args;
mod commands;
mod format;
mod import;
mod install;
mod offline;
mod service;

#[cfg(test)]
mod tests;

use std::error::Error;
use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use args::Cli;
use clap::error::{ContextKind, ErrorKind};

use crate::{i18n, tr_fmt};

fn argument_error(error: &clap::Error) -> String {
    let detail = |kind| error.get(kind).map(ToString::to_string).unwrap_or_default();
    let arg = detail(ContextKind::InvalidArg);
    let message = match error.kind() {
        ErrorKind::ArgumentConflict => {
            tr_fmt!(
                "Cannot use {} and {arg} together",
                "不能同时使用 {} 和 {arg}",
                detail(ContextKind::PriorArg)
            )
        }
        ErrorKind::MissingRequiredArgument => {
            tr_fmt!("Missing required argument {arg}", "请提供必需参数 {arg}")
        }
        ErrorKind::InvalidSubcommand => {
            tr_fmt!(
                "Unknown command {}",
                "无法识别命令 {}",
                detail(ContextKind::InvalidSubcommand)
            )
        }
        ErrorKind::UnknownArgument => tr_fmt!("Unknown argument {arg}", "无法识别参数 {arg}"),
        ErrorKind::InvalidValue | ErrorKind::ValueValidation => match error.source() {
            Some(reason) => tr_fmt!(
                "Invalid value for {arg}. {reason}",
                "参数 {arg} 的值无效。{reason}"
            ),
            None => tr_fmt!(
                "Provide a valid value for {arg}",
                "请为参数 {arg} 提供有效的值"
            ),
        },
        _ => tr_fmt!(
            "Invalid command or argument. {error}",
            "命令或参数无效。{error}"
        ),
    };
    tr_fmt!(
        "{message}. Use --help for usage",
        "{message}。请使用 --help 查看用法"
    )
}

fn parse_result(error: clap::Error) -> ExitCode {
    if !matches!(
        error.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
    ) {
        eprintln!("{}", argument_error(&error));
        return ExitCode::from(2);
    }
    let mut help = error.to_string();
    if i18n::is_zh() {
        help = help
            .replace("[OPTIONS]", "[选项]")
            .replace("[alias: ", "[别名 ")
            .replace("[env: ", "[环境变量 ")
            .replace("[default: ", "[默认值 ");
    }
    if error.use_stderr() || std::env::args_os().any(|arg| arg == "--json") {
        eprint!("{help}");
    } else if let Err(err) = io::stdout().lock().write_all(help.as_bytes()) {
        eprintln!(
            "{}",
            tr_fmt!(
                "Cannot write help to stdout. Check the output path or pipe. {err}",
                "无法输出帮助，请检查输出路径或管道。{err}"
            )
        );
        return ExitCode::from(2);
    }
    ExitCode::from(error.exit_code() as u8)
}

pub fn run() -> ExitCode {
    let raw: Vec<OsString> = std::env::args_os().collect();
    crate::i18n::init_from_args(&raw);
    let args = match Cli::parse_args(raw) {
        Ok(args) => args,
        Err(error) => return parse_result(error),
    };
    match commands::execute(args) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{error:#}");
            ExitCode::from(2)
        }
    }
}
