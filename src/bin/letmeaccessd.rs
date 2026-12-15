use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf, absolute};
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use clap::{
    Parser,
    error::{ContextKind, ErrorKind},
};
use letmeaccess::{
    config::{default_config, default_socket_path, load_config, write_file_atomic},
    control::ControlServer,
    gateway::SshGateway,
    i18n::{self, Locale, t},
    keys::GatewayKeys,
    state::GatewayState,
};
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(version, disable_help_flag = true, disable_version_flag = true,
    about = t("Run the SSH gateway and local control service","启动 SSH 网关和本机控制服务"),
    help_template = t("{about}\n\nUsage: {usage}\n\nOptions:\n{options}", "{about}\n\n用法  {usage}\n\n选项\n{options}"))]
struct Args {
    #[arg(long, env = "LETMEACCESS_CONFIG", hide_env_values = true,
        default_value_os_t = letmeaccess::config::default_config_path(),
        value_name = t("PATH","路径"), help = t("YAML config file path","指定 YAML 配置文件"))]
    config: PathBuf,
    #[arg(long, env = "LETMEACCESS_SOCK", hide_env_values = true, value_name = t("PATH","路径"),
        help = t("Override the control socket path","覆盖控制套接字路径"))]
    socket: Option<PathBuf>,
    #[arg(long, env = "LETMEACCESS_LISTEN", hide_env_values = true, value_name = t("ADDRESS","地址"),
        help = t("Override the SSH listen address, e.g. 127.0.0.1:2222","覆盖 SSH 监听地址，例如 127.0.0.1:2222"))]
    listen: Option<String>,
    #[arg(long, help=t("Create a default config file if missing","配置文件不存在时创建默认配置"))]
    init_if_missing: bool,
    #[arg(long, env = "LETMEACCESS_LANG", hide_env_values = true, value_name = t("LANG","语言"),
        value_parser = i18n::parse_explicit, help=t("Output language: en or zh","输出语言：en 或 zh"))]
    lang: Option<Locale>,
    #[arg(short, long, action = clap::ArgAction::Help,help=t("Show help","显示帮助"))]
    help: Option<bool>,
    #[arg(short = 'V', long, action = clap::ArgAction::Version,help=t("Show version","显示版本"))]
    version: Option<bool>,
}

fn initialize(path: &Path) -> Result<()> {
    let config = default_config("127.0.0.1:2222", &default_socket_path());
    let yaml = serde_yaml_ng::to_string(&config)
        .map_err(|err| anyhow!(msg::generate(&err, path.display())))?;
    // 仅在路径仍为空时发布，避免覆盖其他进程同时创建的配置。
    if let Err(error) = write_file_atomic(path, yaml.as_bytes(), false)
        && error.kind() != std::io::ErrorKind::AlreadyExists
    {
        return Err(error).with_context(|| msg::create(path.display()));
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let raw: Vec<OsString> = std::env::args_os().collect();
    letmeaccess::i18n::init_from_args(&raw);
    let args = match Args::try_parse_from(raw) {
        Ok(args) => args,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            let mut help = error.to_string();
            if i18n::is_zh() {
                help = help
                    .replace("[OPTIONS]", "[选项]")
                    .replace("[env: ", "[环境变量 ")
                    .replace("[default: ", "[默认值 ");
            }
            print!("{help}");
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            let arg = error
                .get(ContextKind::InvalidArg)
                .map(ToString::to_string)
                .unwrap_or_default();
            eprintln!("{}", msg::argument(&arg));
            return ExitCode::from(2);
        }
    };
    match run(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> Result<()> {
    if let Some(lang) = args.lang {
        i18n::set_locale(lang);
    }
    let filter = match std::env::var("RUST_LOG") {
        Ok(value) => EnvFilter::try_new(value).context(msg::log_level())?,
        Err(std::env::VarError::NotPresent) => EnvFilter::new("letmeaccess=info"),
        Err(e) => {
            return Err(e).context(msg::log_encoding());
        }
    };
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    let path = absolute(&args.config).with_context(|| msg::config_path(args.config.display()))?;
    match fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !args.init_if_missing {
                bail!(msg::missing(path.display()));
            }
            initialize(&path)?;
        }
        Err(e) => {
            return Err(e).with_context(|| msg::inspect(path.display()));
        }
    }
    let config = load_config(&path)?;
    let keys = Arc::new(GatewayKeys::load_or_create(&config.host_key, &config.client_key).await?);
    let server_config = keys.server_config();
    let listen = args.listen.as_deref().unwrap_or(&config.listen);
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| msg::listen(listen))?;
    let address = listener.local_addr().context(msg::address())?;
    let socket = match args.socket {
        Some(path) => absolute(&path).with_context(|| msg::socket_path(path.display()))?,
        None => config.socket.clone(),
    };
    let mode = config.socket_mode;
    let state = GatewayState::new(path.clone(), config, keys.clone());
    let mut gateway = SshGateway::new(state.clone(), &keys)?;
    let mut hup = signal(SignalKind::hangup())
        .context(t("Cannot listen for SIGHUP", "无法监听 SIGHUP 信号"))?;
    let mut interrupt = signal(SignalKind::interrupt())
        .context(t("Cannot listen for SIGINT", "无法监听 SIGINT 信号"))?;
    let mut terminate = signal(SignalKind::terminate())
        .context(t("Cannot listen for SIGTERM", "无法监听 SIGTERM 信号"))?;
    let control = ControlServer::bind(socket, mode, state.clone()).await?;
    tracing::info!(
        event = "gateway_started",
        listen = %address,
        socket = %control.socket_path().display(),
        config = %path.display(),
    );

    let shutdown = CancellationToken::new();
    let ssh = async {
        let result = gateway
            .serve(server_config, &listener, shutdown.cancelled())
            .await;
        shutdown.cancel();
        result
    };
    let api = async {
        let result = control.serve(shutdown.cancelled()).await;
        shutdown.cancel();
        result
    };
    let signals = async {
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = interrupt.recv() => break,
                _ = terminate.recv() => break,
                _ = hup.recv() => match state.reload().await {
                    Ok(_) => tracing::info!(event = "config_reloaded", config = %path.display()),
                    Err(error) => tracing::error!(
                        event = "config_reload_failed", config = %path.display(), code = ?error.code,
                        "{}", msg::reload()
                    ),
                },
            }
        }
        shutdown.cancel();
    };
    let (ssh, api, ()) = tokio::join!(ssh, api, signals);
    state.flush_sync().await;
    api?;
    ssh.context(msg::ssh())?;
    tracing::info!(event = "gateway_stopped");
    Ok(())
}

letmeaccess::messages! {
    generate(err, path) => "Cannot generate config file {path}. Check the config fields. {err}", "无法生成配置文件 {path}，请检查配置字段。{err}";
    create(path) => "Cannot create config file {path}. Check directory permissions and hard link support", "无法创建配置文件 {path}，请检查目录权限和硬链接支持";
    argument(arg) => "Invalid argument {arg}. Run letmeaccessd --help to check argument names and values", "参数 {arg} 无效，请运行 letmeaccessd --help 检查参数名称和值";
    log_level => "Cannot parse RUST_LOG. Check the log level", "无法解析 RUST_LOG，请检查日志级别";
    log_encoding => "Cannot read RUST_LOG. Check the character encoding", "无法读取 RUST_LOG，请检查字符编码";
    config_path(path) => "Cannot resolve the full path of config file {path}. Check the file name and current directory", "无法确定配置文件 {path} 的完整路径，请检查文件名和当前目录";
    missing(path) => "Config file {path} does not exist. Run letmeaccess init --config {path}", "配置文件 {path} 不存在，请运行 letmeaccess init --config {path}";
    inspect(path) => "Cannot inspect config file {path}. Check the path and read permissions", "无法检查配置文件 {path}，请检查路径和读取权限";
    listen(listen) => "Cannot listen on SSH address {listen}. Check the address, port availability, and bind permissions", "无法监听 SSH 地址 {listen}，请检查地址、端口占用和绑定权限";
    address => "Cannot read the SSH listen address. Check the network configuration", "无法读取 SSH 监听地址，请检查网络配置";
    socket_path(path) => "Cannot resolve the full path of control socket {path}. Check the file name and current directory", "无法确定控制套接字 {path} 的完整路径，请检查文件名和当前目录";
    reload => "Run letmeaccess validate to check the config file. The gateway will keep using the previous configuration", "请使用 letmeaccess validate 检查配置文件，网关继续使用原配置";
    ssh => "SSH service exited unexpectedly. Check the listen address and system resources", "SSH 服务异常退出，请检查监听地址和系统资源";
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use letmeaccess::config::save_config_atomic;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn initialization_publishes_private_config_without_overwriting_existing_files() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(".cache/agent-work/letmeaccess-tests")
            .join(Uuid::new_v4().to_string());
        let path = dir.join("letmeaccess.yaml");
        initialize(&path).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let mut config = load_config(&path).unwrap().to_yaml();
        config.listen = "127.0.0.1:2223".into();
        save_config_atomic(&path, &config).unwrap();
        initialize(&path).unwrap();
        assert_eq!(load_config(&path).unwrap().listen, config.listen);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }
}
