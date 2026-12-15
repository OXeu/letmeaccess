mod args;
mod format;
mod provision;
mod service;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::error::{ContextKind, ErrorKind};
use serde::Serialize;
use serde_json::json;
use std::error::Error;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, ErrorKind as IoError, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::OnceLock;
use tokio::runtime::{Builder, Runtime};

use crate::client::GatewayClient;
use crate::config::{load_config, sample_config_yaml, validate_listen, write_file_atomic};
use crate::i18n::{self, t};
use crate::protocol::{MAX_FRAME_BYTES, TargetView};
use crate::tr_fmt;
use crate::validation::{
    NormalizedKey, normalize_public_key, parse_host_key_input, validate_ssh_username,
};
use args::*;
use provision::*;

fn argument_error(error: &clap::Error) -> String {
    let detail = |kind| error.get(kind).map(ToString::to_string).unwrap_or_default();
    let arg = detail(ContextKind::InvalidArg);
    let message = match error.kind() {
        ErrorKind::ArgumentConflict => msg::conflict(&arg, detail(ContextKind::PriorArg)),
        ErrorKind::MissingRequiredArgument => msg::required(&arg),
        ErrorKind::InvalidSubcommand => msg::command(detail(ContextKind::InvalidSubcommand)),
        ErrorKind::UnknownArgument => msg::unknown(&arg),
        ErrorKind::InvalidValue | ErrorKind::ValueValidation => match error.source() {
            Some(reason) => msg::value(&arg, reason),
            None => msg::valid(&arg),
        },
        _ => msg::invalid(error),
    };
    msg::help(&message)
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
        eprintln!("{}", msg::help_stdout(&err));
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
    match execute(args) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{error:#}");
            ExitCode::from(2)
        }
    }
}

#[derive(Serialize)]
struct Summary {
    pub config_path: PathBuf,
    pub user_count: usize,
    pub key_count: usize,
    pub target_count: usize,
}

fn validate(path: &Path) -> Result<Summary> {
    let config = load_config(path)?;
    Ok(Summary {
        config_path: config.path,
        user_count: config.users.len(),
        key_count: config.users.values().map(|user| user.keys.len()).sum(),
        target_count: config.targets.len(),
    })
}

fn validate_init(listen: &str, socket: &Path) -> Result<()> {
    validate_listen(listen)?;
    ensure!(
        socket
            .to_str()
            .is_some_and(|s| !s.is_empty() && !s.contains('\0')),
        msg::socket(socket.display())
    );
    Ok(())
}

fn init(path: &Path, socket: &Path, listen: &str, force: bool) -> Result<PathBuf> {
    validate_init(listen, socket).context(msg::options())?;
    let path = std::path::absolute(path).with_context(|| msg::path(path.display()))?;
    path.parent().context(msg::filename())?;
    let yaml = sample_config_yaml(listen, socket);
    write_file_atomic(&path, yaml.as_bytes(), force)
        .map_err(|err| {
            if !force && err.kind() == IoError::AlreadyExists {
                anyhow!(msg::exists())
            } else {
                err.into()
            }
        })
        .with_context(|| msg::create(path.display()))?;
    Ok(path)
}

fn read_input(value: Option<String>, file: Option<&Path>, flag: &str) -> Result<(String, String)> {
    let (input, source) = match (value, file) {
        (Some(key), None) => (key, flag.to_owned()),
        (None, Some(path)) => {
            let (reader, source): (Box<dyn Read>, _) = if path == Path::new("-") {
                (
                    Box::new(io::stdin().lock()),
                    t("stdin", "标准输入").to_owned(),
                )
            } else {
                let file = File::open(path).with_context(|| msg::open_key(path.display()))?;
                (Box::new(file), path.display().to_string())
            };
            let mut input = String::new();
            reader
                .take(MAX_FRAME_BYTES as u64 + 1)
                .read_to_string(&mut input)
                .with_context(|| msg::read_key(&source))?;
            (input, source)
        }
        _ => bail!(msg::source(flag)),
    };
    ensure!(
        input.len() <= MAX_FRAME_BYTES,
        msg::oversized(&source, MAX_FRAME_BYTES)
    );
    Ok((input, source))
}

fn parse_key(input: &str, source: &str) -> Result<NormalizedKey> {
    normalize_public_key(input).map_err(|err| anyhow!(msg::parse(source, &err)))
}

fn online<T, E: Into<anyhow::Error>>(request: impl Future<Output = Result<T, E>>) -> Result<T> {
    static RUNTIME: OnceLock<io::Result<Runtime>> = OnceLock::new();
    let runtime = RUNTIME
        .get_or_init(|| Builder::new_current_thread().enable_all().build())
        .as_ref()
        .map_err(|error| anyhow!("{error}"))?;
    runtime.block_on(request).map_err(Into::into)
}

fn find_target(client: &GatewayClient, slug: &str) -> Result<TargetView> {
    online(client.list_targets())?
        .into_iter()
        .find(|target| target.slug == slug)
        .with_context(|| msg::missing_target(slug))
}

fn listen_port(listen: &str) -> Result<(u16, bool)> {
    let (host, port) = listen
        .rsplit_once(':')
        .context(t("Missing gateway port", "缺少网关端口"))?;
    let host = host.trim_matches(['[', ']']);
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    Ok((
        port.parse()
            .context(t("Invalid gateway port", "网关端口无效"))?,
        loopback,
    ))
}

struct Output {
    json: bool,
}

impl Output {
    fn show<T: Serialize + ?Sized>(
        &self,
        data: &T,
        human: impl FnOnce(&T) -> String,
    ) -> Result<()> {
        let text = if self.json {
            serde_json::to_string(data).with_context(msg::json)?
        } else {
            human(data)
        };
        writeln!(io::stdout().lock(), "{text}").with_context(msg::stdout)
    }

    fn item<T: Serialize>(&self, item: &T, prefix: &str, render: fn(&T) -> String) -> Result<()> {
        self.show(item, |item| format!("{prefix}{}", render(item)))
    }

    fn list<T: Serialize>(&self, items: &[T], empty: &str, render: fn(&T) -> String) -> Result<()> {
        self.show(items, |items| {
            if items.is_empty() {
                return empty.to_owned();
            }
            items.iter().map(render).collect::<Vec<_>>().join("\n")
        })
    }

    fn keys(&self, client: &GatewayClient, action: Keys) -> Result<()> {
        match action {
            Keys::List { username } => {
                let items = online(client.list_keys(username.as_deref()))?;
                self.list(
                    &items,
                    t("No registered keys", "没有已登记的公钥"),
                    format::key,
                )
            }
            Keys::Add {
                username,
                label,
                input,
                id,
            } => {
                let (keys, label) = if let Some(github) = input.github {
                    (
                        fetch_github_keys(&github)?,
                        label.unwrap_or_else(|| format!("github:{github}")),
                    )
                } else {
                    let label = label.context(t("Specify --label", "请指定 --label"))?;
                    let (text, source) = read_input(input.key, input.key_file.as_deref(), "--key")?;
                    let keys = if input.key_file.is_some() && text.lines().nth(1).is_some() {
                        key_lines(&text)
                            .map(|line| parse_key(line, &source))
                            .collect::<Result<Vec<_>>>()?
                    } else {
                        vec![parse_key(&text, &source)?]
                    };
                    ensure!(!keys.is_empty(), msg::no_keys(&source));
                    if let [key] = keys.as_slice() {
                        let added = online(client.add_key(
                            &username,
                            &label,
                            &key.public_key,
                            id.as_deref(),
                        ))?;
                        return self.item(
                            &added,
                            t("Added public key  ", "已添加公钥  "),
                            format::key,
                        );
                    }
                    (keys, label)
                };
                let result = online(import_keys(client, &username, &label, keys, id.as_deref()))?;
                self.show(&result, Imported::summary)
            }
            Keys::Remove { username, key } => {
                let removed = online(client.remove_key(&username, &key))?;
                self.item(
                    &removed,
                    t("Removed public key  ", "已移除公钥  "),
                    format::key,
                )
            }
        }
    }

    fn access(&self, client: &GatewayClient, action: Access) -> Result<()> {
        let grants = match action {
            Access::List { username } => online(client.list_access(username.as_deref()))?,
            Access::Grant {
                username,
                targets,
                user,
                expires,
            } => online(client.grant_access(
                &username,
                &targets,
                user.as_deref(),
                expires.timestamp().map_err(anyhow::Error::msg)?,
            ))?,
            Access::Revoke { username, targets } => {
                online(client.revoke_access(&username, &targets))?
            }
        };
        self.list(
            &grants,
            t("No access grants", "尚未授予目标访问权限"),
            format::access,
        )
    }

    fn targets(&self, client: &GatewayClient, action: Targets) -> Result<()> {
        match action {
            Targets::List => self.list(
                &online(client.list_targets())?,
                t("No targets configured", "尚未配置目标"),
                format::target,
            ),
            Targets::Add {
                slug,
                host,
                port,
                user,
                input,
                yes,
                install_gateway_key,
            } => {
                let key = if input.fetch_host_key {
                    let key = online(crate::upstream::fetch_host_key(&host, port))?;
                    confirm_host_key(&host, port, &key, yes, self.json)?;
                    key
                } else {
                    let (text, source) =
                        read_input(input.host_key, input.host_key_file.as_deref(), "--host-key")?;
                    parse_host_key_input(&text)
                        .map_err(anyhow::Error::msg)
                        .with_context(|| msg::host_key(&source))?
                };
                let added = online(client.add_target(&slug, &host, port, &user, &key.public_key))?;
                if !self.json || !install_gateway_key {
                    self.item(&added, t("Added target  ", "已添加目标  "), format::target)?;
                }
                if install_gateway_key {
                    self.install_key(client, &slug)?;
                }
                Ok(())
            }
            Targets::InstallKey { slug } => self.install_key(client, &slug),
            Targets::Remove { slug } => {
                let removed = online(client.remove_target(&slug))?;
                self.item(
                    &removed,
                    t("Removed target  ", "已移除目标  "),
                    format::target,
                )
            }
            Targets::Test { slug } => {
                let result = online(client.test_target(&slug))?;
                if self.json || result.reachable {
                    self.show(&result, format::test)?;
                }
                ensure!(result.reachable, "{}", format::test(&result));
                Ok(())
            }
        }
    }

    fn install_key(&self, client: &GatewayClient, slug: &str) -> Result<()> {
        let key = online(client.gateway_key())?;
        let target = find_target(client, slug)?;
        install(&target, &key.public_key)?;
        self.show(&json!({"slug":slug, "installed":true}), |_| {
            msg::installed(slug)
        })
    }

    fn share(&self, client: &GatewayClient, args: ShareArgs) -> Result<()> {
        let target = args.target;
        let github = args.github;
        let user = args.user;
        let username = args.username.unwrap_or_else(|| github.to_ascii_lowercase());
        validate_ssh_username(&username).map_err(|reason| anyhow!(msg::username(&reason)))?;
        let destination = find_target(client, &target)?;
        let keys = fetch_github_keys(&github)?;
        let imported = online(import_keys(
            client,
            &username,
            &format!("github:{github}"),
            keys,
            None,
        ))?;
        let expires_at = args.expires.timestamp().map_err(anyhow::Error::msg)?;
        let grants = online(client.grant_access(
            &username,
            std::slice::from_ref(&target),
            user.as_deref(),
            expires_at,
        ))?;
        let grant = grants
            .first()
            .context(t("Missing access grant", "未收到目标授权"))?;
        let (port, loopback) = listen_port(&online(client.status())?.listen)?;
        let command = format!("ssh -p {port} {username}:{target}@<PUBLIC_HOST>");
        self.show(&json!({
            "username":username, "target":target, "github_user":github,
            "remote_username": user.as_ref().unwrap_or(&destination.username),
            "expires_at":expires_at, "added_keys":imported.added.len(), "skipped_keys":imported.skipped,
            "ssh_command":command, "loopback_warning":loopback,
        }), |_| {
            let mut text = tr_fmt!(
                "{}\nGranted access  {}\n{command}", "{}\n已授予访问权限  {}\n{command}",
                imported.summary(), format::access(grant)
            );
            if loopback {
                text.push_str(&tr_fmt!(
                    "\nWARNING: The gateway listens only on loopback. Run letmeaccess service install --listen 0.0.0.0:{port} or restart letmeaccessd --listen 0.0.0.0:{port}. Open TCP port {port} in the firewall and forward it if needed.",
                    "\n警告：网关仅监听回环地址。请运行 letmeaccess service install --listen 0.0.0.0:{port} 或使用 letmeaccessd --listen 0.0.0.0:{port} 重启网关。在防火墙中放行 TCP 端口 {port}，必要时设置端口转发。"
                ));
            }
            text
        })
    }

    fn sessions(&self, client: &GatewayClient, action: Sessions) -> Result<()> {
        match action {
            Sessions::List => self.list(
                &online(client.list_sessions())?,
                t("No active sessions", "当前没有会话"),
                format::session,
            ),
            Sessions::Kick(selector) => {
                let ids = online(client.kick_sessions(
                    selector.session_id.as_deref(),
                    selector.user.as_deref(),
                    selector.target.as_deref(),
                ))?;
                self.show(ids.as_slice(), format::kicked)
            }
        }
    }
}

fn execute(args: Cli) -> Result<ExitCode> {
    if let Some(lang) = args.lang {
        i18n::set_locale(lang);
    }
    let output = Output { json: args.json };
    let client = GatewayClient::new(args.socket);
    match args.command {
        Action::Status => output.item(&online(client.status())?, "", format::status)?,
        Action::GatewayKey => output.show(&online(client.gateway_key())?, format::gateway_key)?,
        Action::Reload => output.item(
            &online(client.reload())?,
            t("Configuration reloaded\n", "已重新加载配置\n"),
            format::status,
        )?,
        Action::Users => output.list(
            &online(client.list_users())?,
            t("No registered users", "尚未登记用户"),
            format::user,
        )?,
        Action::Share(args) => output.share(&client, args)?,
        Action::Keys(action) => output.keys(&client, action)?,
        Action::Access(action) => output.access(&client, action)?,
        Action::Targets(action) => output.targets(&client, action)?,
        Action::Sessions(action) => output.sessions(&client, action)?,
        Action::Service(action) => {
            let socket = args.socket_explicit.then_some(client.socket_path());
            service::execute(action, socket, &output)?;
        }
        Action::Verify {
            username,
            input,
            target,
        } => {
            let (text, source) = read_input(input.key, input.key_file.as_deref(), "--key")?;
            let key = parse_key(&text, &source)?.public_key;
            let result = online(client.verify(&username, &key, target.as_deref()))?;
            output.show(&result, format::verify)?;
            if !result.authorized {
                return Ok(ExitCode::FAILURE);
            }
        }
        Action::Init {
            file,
            listen,
            force,
        } => {
            let path = init(&file.config, client.socket_path(), &listen, force)?;
            output.show(
                &json!({ "config_path": path.display().to_string() }),
                |_| msg::created(path.display()),
            )?;
        }
        Action::Validate(file) => output.show(&validate(&file.config)?, format::summary)?,
    }
    Ok(ExitCode::SUCCESS)
}

messages! {
    conflict(arg, prior) => "Cannot use {prior} and {arg} together", "不能同时使用 {prior} 和 {arg}";
    required(arg) => "Missing required argument {arg}", "请提供必需参数 {arg}";
    command(name) => "Unknown command {name}", "无法识别命令 {name}";
    unknown(arg) => "Unknown argument {arg}", "无法识别参数 {arg}";
    value(arg, reason) => "Invalid value for {arg}. {reason}", "参数 {arg} 的值无效。{reason}";
    valid(arg) => "Provide a valid value for {arg}", "请为参数 {arg} 提供有效的值";
    invalid(error) => "Invalid command or argument. {error}", "命令或参数无效。{error}";
    help(message) => "{message}. Use --help for usage", "{message}。请使用 --help 查看用法";
    help_stdout(err) => "Cannot write help to stdout. Check the output path or pipe. {err}", "无法输出帮助，请检查输出路径或管道。{err}";
    open_key(path) => "Cannot open public key file {path}. Check the path and read permissions", "无法打开公钥文件 {path}，请检查路径和读取权限";
    read_key(source) => "Cannot read a public key from {source}. Check permissions and UTF-8 encoding", "无法从 {source} 读取公钥，请检查文件权限和 UTF-8 编码";
    source(flag) => "Use exactly one of {flag} or {flag}-file to provide the public key", "请只使用 {flag} 或 {flag}-file 中的一项指定公钥";
    oversized(source, max_frame_bytes) => "{source} exceeds {max_frame_bytes} bytes. Provide one line containing an OpenSSH public key", "{source} 超过 {max_frame_bytes} 字节，请只提供一行 OpenSSH 公钥";
    parse(source, err) => "Cannot parse the public key from {source}. {err}", "无法解析来自 {source} 的公钥。{err}";
    missing_target(slug) => "Target {slug} was not found. Check letmeaccess targets list or add it with letmeaccess targets add {slug}", "未找到目标 {slug}。请使用 letmeaccess targets list 检查，或使用 letmeaccess targets add {slug} 添加目标";
    json => "Cannot encode JSON. Check that paths are valid UTF-8", "无法生成 JSON，请检查路径是否使用 UTF-8 编码";
    stdout => "Cannot write to stdout. Check the output path or pipe", "无法写入标准输出，请检查输出路径或管道";
    no_keys(source) => "No public keys in {source}", "{source} 中没有公钥";
    host_key(source) => "Invalid host key from {source}", "来自 {source} 的主机公钥无效";
    installed(slug) => "Installed the gateway public key on {slug}", "已在目标 {slug} 上安装网关公钥";
    username(reason) => "{reason}. Choose a gateway username with --as", "{reason}。请用 --as 指定网关用户名";
    created(path) => "Created config file {path}", "已创建配置文件 {path}";
    socket(path) => "Invalid socket path {path}. Use --socket to specify a nonempty UTF-8 path", "套接字路径 {path} 无效，请用 --socket 指定非空的 UTF-8 路径";
    options => "Check the values of --listen and --socket", "请检查 --listen 和 --socket 的值";
    path(path) => "Cannot resolve config path {path}. Check the current directory", "无法解析配置路径 {path}，请检查当前目录";
    filename => "Use --config to specify a config file name", "请用 --config 指定配置文件名";
    exists => "File already exists. Use --config to specify another path or --force to overwrite it", "文件已存在。请使用 --config 指定其他路径，或使用 --force 覆盖";
    create(path) => "Cannot create config file {path}", "无法创建配置文件 {path}";
}
