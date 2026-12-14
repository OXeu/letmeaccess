use std::path::PathBuf;

use clap::{
    ArgAction, Args, ColorChoice, Command, CommandFactory, FromArgMatches, Parser, Subcommand,
    parser::ValueSource,
};

use crate::i18n::{self, Locale, t};
use crate::validation::{
    parse_duration_secs, validate_github_username, validate_port, validate_remote_username,
    validate_ssh_username, validate_target_pattern, validate_target_slug,
};

#[derive(Parser)]
#[command(name = "letmeaccess", about = "Manage the letmeaccess SSH gateway", color = ColorChoice::Never,
    disable_help_subcommand = true, disable_help_flag = true)]
pub(super) struct Cli {
    /// Control socket path
    #[arg(
        short,
        long,
        global = true,
        env = "LETMEACCESS_SOCK",
        hide_env_values = true,
        default_value_os_t = crate::config::default_socket_path(),
        value_name = "PATH"
    )]
    pub socket: PathBuf,

    #[arg(skip)]
    pub socket_explicit: bool,

    /// Print results as JSON
    #[arg(long, global = true)]
    pub json: bool,

    /// Output language: en or zh
    #[arg(
        long,
        global = true,
        env = "LETMEACCESS_LANG",
        hide_env_values = true,
        value_name = "LANG",
        value_parser = parse_lang
    )]
    pub lang: Option<Locale>,

    /// Show help
    #[arg(short, long, global = true, action = ArgAction::Help)]
    help: Option<bool>,

    #[command(subcommand)]
    pub command: Action,
}

const SECTIONS_EN: [&str; 3] = [
    "{about}\n\nUsage: {usage}\n\nCommands:\n{subcommands}\n\nOptions:\n{options}\n",
    "{about}\n\nUsage: {usage}\n\nArguments:\n{positionals}\n\nOptions:\n{options}\n",
    "{about}\n\nUsage: {usage}\n\nOptions:\n{options}\n",
];
const SECTIONS_ZH: [&str; 3] = [
    "{about}\n\n用法  {usage}\n\n命令\n{subcommands}\n\n选项\n{options}\n",
    "{about}\n\n用法  {usage}\n\n参数\n{positionals}\n\n选项\n{options}\n",
    "{about}\n\n用法  {usage}\n\n选项\n{options}\n",
];

fn about_zh(path: &str) -> Option<&'static str> {
    Some(match path {
        "" => "管理 letmeaccess SSH 网关",
        "status" => "查看网关状态",
        "gateway-key" => "查看网关客户端公钥和指纹，将公钥添加到目标主机的 authorized_keys",
        "reload" => "重新加载网关配置",
        "users" => "列出用户、公钥数量和已授权目标",
        "share" => "导入 GitHub 公钥并分享目标访问权限",
        "access" => "管理用户的目标访问权限",
        "access list" => "列出目标授权，可按用户名筛选",
        "access grant" => "授予或更新用户的目标访问权限",
        "access revoke" => "撤销用户的目标访问权限",
        "keys" => "管理用户公钥",
        "keys list" => "列出公钥，可按用户名筛选",
        "keys add" => "为用户添加公钥",
        "keys remove" => "根据公钥 ID 或 SHA256 指纹移除公钥",
        "targets" => "管理上游目标",
        "targets list" => "列出目标",
        "targets add" => "添加目标并指定主机公钥",
        "targets install-key" => "通过 SSH 将网关公钥安装到目标主机",
        "targets remove" => "移除目标",
        "targets test" => "测试网关能否通过 SSH 登录目标",
        "verify" => "检查公钥授权。允许时返回 0，拒绝时返回 1，出错时返回 2",
        "sessions" => "管理当前会话",
        "sessions list" => "列出当前会话",
        "sessions kick" => "断开指定会话，或断开指定用户或目标的全部会话",
        "init" => "离线创建示例配置，相对路径以配置文件所在目录为准",
        "validate" => "离线检查配置，统计用户、公钥和目标数量",
        "service" => "管理 letmeaccessd 的 systemd 服务",
        "service unit" => "打印生成的 systemd 服务配置而不安装",
        "service install" => "安装并启动 letmeaccessd 的 systemd 服务",
        "service uninstall" => "停止并移除 letmeaccessd 的 systemd 服务",
        _ => return None,
    })
}

fn help_zh(path: &str, id: &str) -> Option<&'static str> {
    Some(match (path, id) {
        ("access grant" | "share", "user") => "指定远端登录用户，省略时使用目标的默认用户",
        ("access grant" | "access revoke", "targets") => "目标标识，或使用 '*' 表示所有目标",
        (_, "expires") => "授权时长，例如 30s、15m、1h30m、7d、1w，never 表示永不过期",
        (_, "github") => "从 GitHub 用户账号导入 SSH 公钥",
        ("share", "target") => "要分享的目标标识",
        ("share", "username") => "网关用户名，默认为小写 GitHub 用户名",
        ("targets add", "fetch_host_key") => "从目标获取 SSH 主机公钥并核实指纹",
        ("targets add", "yes") => "信任获取的主机公钥，跳过确认",
        ("targets add", "install_gateway_key") => "添加目标后通过 SSH 安装网关公钥",
        ("verify", "target") => "同时检查目标",
        ("sessions kick", "target") => "断开目标的全部会话",
        ("sessions kick", "user") => "断开用户的全部会话",
        ("sessions kick", "session_id") => "断开单个会话",
        ("targets add", "user") => "目标主机上的登录用户",
        ("keys add", "label") => "公钥标签（必填，使用 --github 时默认为 github:<用户名>）",
        ("keys add", "key_file") => "从文件导入一个或多个公钥，使用 - 从标准输入读取",
        ("keys add", "id") => "指定公钥 ID，省略时自动生成",
        ("keys remove", "key") => return None,
        (_, "key") => "单行 OpenSSH 公钥",
        (_, "key_file") => "读取公钥文件，使用 - 从标准输入读取",
        (_, "host_key") => "已核实的 OpenSSH 主机公钥或 ssh-keyscan 输出",
        (_, "host_key_file") => "读取主机公钥文件或 ssh-keyscan 输出，使用 - 从标准输入读取",
        ("targets add", "host") => "主机名或 IP 地址",
        ("targets add", "port") => "SSH 端口",
        (_, "listen") => "SSH 监听地址",
        ("init", "force") => "覆盖已有配置文件",
        (_, "user") => "使用当前用户的 systemd 服务",
        (_, "system") => "使用系统级 systemd 服务",
        (_, "name") => "服务名称，不含 .service 后缀",
        (_, "binary") => "letmeaccessd 可执行文件路径",
        (_, "run_as") => "运行系统级服务的用户",
        (_, "unit_dir") => "systemd 服务配置文件所在目录",
        (_, "no_enable") => "不设置服务自动启动",
        (_, "no_start") => "不立即启动服务",
        (_, "no_systemctl") => "仅操作服务配置文件，不调用 systemctl",
        (_, "config") => "YAML 配置文件路径",
        (_, "socket") => "控制套接字路径",
        (_, "json") => "以 JSON 输出结果",
        (_, "lang") => "输出语言：en 或 zh",
        (_, "help") => "查看帮助",
        _ => return None,
    })
}

fn value_name_zh(path: &str, id: &str) -> Option<&'static str> {
    Some(match (path, id) {
        ("access grant" | "share", "user") => "远端用户",
        ("access grant" | "access revoke", "targets") => "目标",
        (_, "expires") => "时长",
        (_, "github") => "GitHub用户名",
        ("keys remove", "key") => "ID或指纹",
        (_, "key") | (_, "host_key") => "公钥",
        (_, "key_file") | (_, "host_key_file") => "路径或-",
        (_, "socket" | "config" | "binary" | "unit_dir") => "路径",
        (_, "lang") => "语言",
        (_, "listen") => "主机:端口",
        (_, "username" | "run_as") | ("sessions kick" | "targets add", "user") => "用户名",
        (_, "label" | "name") => "名称",
        (_, "target") | (_, "slug") => "目标标识",
        (_, "host") => "主机",
        (_, "port") => "端口",
        (_, "session_id") => "会话ID",
        _ => return None,
    })
}

fn localized(command: Command) -> Command {
    localize(command, "")
}

fn localize(command: Command, path: &str) -> Command {
    let zh = i18n::is_zh();
    let sections = if zh { SECTIONS_ZH } else { SECTIONS_EN };
    let section = if command.has_subcommands() {
        0
    } else if command.get_positionals().next().is_some() {
        1
    } else {
        2
    };
    let mut command = command.help_template(sections[section]);
    if zh {
        command = command.subcommand_value_name("命令");
        if let Some(about) = about_zh(path) {
            command = command.about(about);
        }
        let ids: Vec<String> = command
            .get_arguments()
            .map(|arg| arg.get_id().to_string())
            .collect();
        for id in ids {
            command = command.mut_arg(id.as_str(), |mut arg| {
                if let Some(help) = help_zh(path, &id) {
                    arg = arg.help(help);
                }
                if let Some(name) = value_name_zh(path, &id) {
                    arg = arg.value_name(name);
                }
                arg
            });
        }
    }
    let names: Vec<String> = command
        .get_subcommands()
        .map(|sub| sub.get_name().to_owned())
        .collect();
    for name in names {
        let child = if path.is_empty() {
            name.clone()
        } else {
            format!("{path} {name}")
        };
        command = command.mut_subcommand(name.as_str(), |sub| localize(sub, &child));
    }
    command
}

impl Cli {
    pub fn parse_args(
        args: impl IntoIterator<Item = std::ffi::OsString>,
    ) -> clap::error::Result<Self> {
        let matches = localized(Self::command()).try_get_matches_from(args)?;
        let mut cli = Self::from_arg_matches(&matches)?;
        cli.socket_explicit = matches.value_source("socket") != Some(ValueSource::DefaultValue);
        Ok(cli)
    }
}

fn parse_lang(value: &str) -> Result<Locale, String> {
    i18n::parse_explicit(value)
}

fn username(value: &str) -> Result<String, String> {
    validate_ssh_username(value)?;
    Ok(value.into())
}

fn slug(value: &str) -> Result<String, String> {
    validate_target_slug(value)?;
    Ok(value.into())
}

fn target_pattern(value: &str) -> Result<String, String> {
    validate_target_pattern(value)?;
    Ok(value.into())
}

fn port(value: &str) -> Result<u16, String> {
    let port = value.parse().map_err(|_| {
        t(
            "enter an integer between 1 and 65535",
            "请输入 1 至 65535 之间的整数",
        )
    })?;
    validate_port(port)
}

#[derive(Subcommand)]
pub(super) enum Action {
    /// Show gateway status
    Status,
    /// Show the gateway client public key and fingerprint; add the key to the target's authorized_keys
    GatewayKey,
    /// Reload the gateway configuration
    Reload,
    /// List users, key counts, and granted targets
    Users,
    /// Import GitHub keys and share access to a target
    Share(ShareArgs),
    /// Manage user public keys
    #[command(subcommand, visible_alias = "key")]
    Keys(Keys),
    /// Manage user access to targets
    #[command(subcommand)]
    Access(Access),
    /// Manage upstream targets
    #[command(subcommand, visible_alias = "target")]
    Targets(Targets),
    /// Check key authorization. Exit code 0 allowed, 1 denied, 2 error
    #[command(visible_alias = "check")]
    Verify {
        #[arg(value_name = "USERNAME", value_parser = username)]
        username: String,
        #[command(flatten)]
        input: KeyInput,
        /// Also check access to this target
        #[arg(long, value_name = "TARGET", value_parser = slug)]
        target: Option<String>,
    },
    /// Manage active sessions
    #[command(subcommand, visible_alias = "session")]
    Sessions(Sessions),
    /// Create a sample config offline; relative paths resolve from the config directory
    Init {
        #[command(flatten)]
        file: ConfigFile,
        /// SSH listen address
        #[arg(long, default_value = "127.0.0.1:2222", value_name = "HOST:PORT")]
        listen: String,
        /// Overwrite an existing config file
        #[arg(long)]
        force: bool,
    },
    /// Check the config offline and count users, keys, and targets
    Validate(ConfigFile),
    /// Manage the letmeaccessd systemd service
    #[command(subcommand)]
    Service(Service),
}

fn github_username(value: &str) -> Result<String, String> {
    validate_github_username(value)?;
    Ok(value.into())
}

#[derive(Clone, Copy)]
pub(super) struct Expiry(Option<i64>);

impl Expiry {
    pub fn timestamp(self) -> Result<Option<i64>, String> {
        self.0
            .map(|duration| {
                crate::state::now()
                    .checked_add(duration)
                    .ok_or_else(|| t("Grant duration is too long", "授权时长过长").to_owned())
            })
            .transpose()
    }
}

impl std::str::FromStr for Expiry {
    type Err = String;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let expiry = Self(parse_duration_secs(value)?);
        expiry.timestamp()?;
        Ok(expiry)
    }
}

#[derive(Args)]
pub(super) struct ShareArgs {
    /// Target slug to share
    #[arg(value_name = "TARGET", value_parser = slug)]
    pub target: String,
    /// Import SSH public keys from a GitHub account
    #[arg(long, value_name = "GH_USER", value_parser = github_username)]
    pub github: String,
    /// Gateway username (defaults to the lowercase GitHub username)
    #[arg(long = "as", value_name = "USERNAME")]
    pub username: Option<String>,
    /// Remote login user (defaults to the target's username)
    #[arg(long, value_name = "REMOTE_USER", value_parser = validate_remote_username)]
    pub user: Option<String>,
    /// Grant duration, e.g. 30s, 15m, 1h30m, 7d, 1w or never
    #[arg(long, default_value = "never", value_name = "DURATION")]
    pub expires: Expiry,
}

#[derive(Args)]
pub(super) struct ConfigFile {
    /// YAML config file path
    #[arg(long, default_value_os_t = crate::config::default_config_path(), value_name = "PATH")]
    pub config: PathBuf,
}

#[derive(Subcommand)]
pub(super) enum Service {
    /// Print the systemd unit without installing
    Unit(UnitArgs),
    /// Install and start a systemd service for letmeaccessd
    Install(InstallArgs),
    /// Stop and remove the letmeaccessd systemd service
    Uninstall(UninstallArgs),
}

#[derive(Args)]
#[group(multiple = false)]
pub(super) struct ScopeArgs {
    /// Use the current user's systemd service
    #[arg(long)]
    pub user: bool,
    /// Use a system-wide systemd service
    #[arg(long)]
    pub system: bool,
}

fn service_name(value: &str) -> Result<String, String> {
    if value.len() > 64
        || !value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    {
        return Err(t(
            "Use 1 to 64 ASCII letters, digits, underscores, dots or hyphens, starting with a letter or digit",
            "请使用 1 至 64 个英文字母、数字、下划线、点或连字符，并以英文字母或数字开头",
        ).into());
    }
    Ok(value.into())
}

fn listen_address(value: &str) -> Result<String, String> {
    crate::config::validate_listen(value).map_err(|error| error.to_string())?;
    Ok(value.into())
}

fn run_as_user(value: &str) -> Result<String, String> {
    if value.is_empty()
        || value.contains(['%', '\\'])
        || value.contains(char::is_whitespace)
        || value.contains(char::is_control)
    {
        return Err(t("Specify a valid system user", "请指定有效的系统用户").into());
    }
    Ok(value.into())
}

#[derive(Args)]
pub(super) struct ServiceArgs {
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Service name without the .service suffix
    #[arg(long, default_value = "letmeaccess", value_parser = service_name)]
    pub name: String,
}

#[derive(Args)]
pub(super) struct UnitArgs {
    #[command(flatten)]
    pub service: ServiceArgs,
    /// YAML config file path
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// SSH listen address
    #[arg(long, value_name = "HOST:PORT", value_parser = listen_address)]
    pub listen: Option<String>,
    /// Path to the letmeaccessd executable
    #[arg(long, value_name = "PATH")]
    pub binary: Option<PathBuf>,
    /// User to run the system service as
    #[arg(long, value_name = "USER", conflicts_with = "user", value_parser = run_as_user)]
    pub run_as: Option<String>,
}

#[derive(Args)]
pub(super) struct InstallArgs {
    #[command(flatten)]
    pub unit: UnitArgs,
    /// Directory for the systemd unit file
    #[arg(long, value_name = "PATH")]
    pub unit_dir: Option<PathBuf>,
    /// Skip enabling the service at boot or login
    #[arg(long)]
    pub no_enable: bool,
    /// Skip starting the service immediately
    #[arg(long)]
    pub no_start: bool,
    /// Only write the unit file without calling systemctl
    #[arg(long)]
    pub no_systemctl: bool,
}

#[derive(Args)]
pub(super) struct UninstallArgs {
    #[command(flatten)]
    pub service: ServiceArgs,
    /// Directory for the systemd unit file
    #[arg(long, value_name = "PATH")]
    pub unit_dir: Option<PathBuf>,
    /// Only remove the unit file without calling systemctl
    #[arg(long)]
    pub no_systemctl: bool,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
pub(super) struct KeyInput {
    /// One-line OpenSSH public key
    #[arg(long, value_name = "PUBKEY")]
    pub key: Option<String>,
    /// Read the public key from a file, or - for stdin
    #[arg(long, value_name = "PATH|-")]
    pub key_file: Option<PathBuf>,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
pub(super) struct AddKeyInput {
    /// One-line OpenSSH public key
    #[arg(long, value_name = "PUBKEY")]
    pub key: Option<String>,
    /// Import one or more public keys from a file, or - for stdin
    #[arg(long, value_name = "PATH|-")]
    pub key_file: Option<PathBuf>,
    /// Import SSH public keys from a GitHub account
    #[arg(long, value_name = "GH_USER", value_parser = github_username)]
    pub github: Option<String>,
}

#[derive(Subcommand)]
pub(super) enum Keys {
    /// List keys, optionally for one user
    #[command(visible_alias = "ls")]
    List {
        #[arg(value_name = "USERNAME", value_parser = username)]
        username: Option<String>,
    },
    /// Add a public key for a user
    Add {
        #[arg(value_name = "USERNAME", value_parser = username)]
        username: String,
        /// Key label (required unless --github sets it to github:<user>)
        #[arg(long, value_name = "NAME", required_unless_present = "github")]
        label: Option<String>,
        #[command(flatten)]
        input: AddKeyInput,
        /// Key ID (generated if omitted)
        #[arg(long, value_name = "ID")]
        id: Option<String>,
    },
    /// Remove a key by ID or SHA256 fingerprint
    #[command(visible_alias = "rm")]
    Remove {
        #[arg(value_name = "USERNAME", value_parser = username)]
        username: String,
        #[arg(value_name = "ID|FINGERPRINT")]
        key: String,
    },
}

#[derive(Subcommand)]
pub(super) enum Access {
    /// List access grants, optionally for one user
    #[command(visible_alias = "ls")]
    List {
        #[arg(value_name = "USERNAME", value_parser = username)]
        username: Option<String>,
    },
    /// Grant or update a user's access to targets
    #[command(visible_alias = "add")]
    Grant {
        #[arg(value_name = "USERNAME", value_parser = username)]
        username: String,
        /// Target slugs or '*' for all targets
        #[arg(value_name = "TARGET", required = true, num_args = 1.., value_parser = target_pattern)]
        targets: Vec<String>,
        /// Remote login user (defaults to the target's username)
        #[arg(long, value_name = "REMOTE_USER", value_parser = validate_remote_username)]
        user: Option<String>,
        /// Grant duration, e.g. 30s, 15m, 1h30m, 7d, 1w or never
        #[arg(long, default_value = "never", value_name = "DURATION")]
        expires: Expiry,
    },
    /// Revoke a user's access to targets
    #[command(visible_alias = "rm")]
    Revoke {
        #[arg(value_name = "USERNAME", value_parser = username)]
        username: String,
        /// Target slugs or '*' for all targets
        #[arg(value_name = "TARGET", required = true, num_args = 1.., value_parser = target_pattern)]
        targets: Vec<String>,
    },
}

#[derive(Args)]
#[group(required = true, multiple = false)]
pub(super) struct HostKeyInput {
    /// Verified OpenSSH host public key or ssh-keyscan output
    #[arg(long, value_name = "PUBKEY")]
    pub host_key: Option<String>,
    /// Read a host key or ssh-keyscan output from a file, or - for stdin
    #[arg(long, value_name = "PATH|-")]
    pub host_key_file: Option<PathBuf>,
    /// Fetch the SSH host key from the target and verify its fingerprint
    #[arg(long)]
    pub fetch_host_key: bool,
}

#[derive(Subcommand)]
pub(super) enum Targets {
    /// List targets
    #[command(visible_alias = "ls")]
    List,
    /// Add a target with its pinned host key
    Add {
        #[arg(value_name = "SLUG", value_parser = slug)]
        slug: String,
        /// Hostname or IP address
        #[arg(long, value_name = "HOST", value_parser = crate::validation::validate_host)]
        host: String,
        /// SSH port
        #[arg(long, default_value_t = 22, value_name = "PORT", value_parser = port)]
        port: u16,
        /// Login user on the target host
        #[arg(long, default_value = "root", value_name = "USER", value_parser = validate_remote_username)]
        user: String,
        #[command(flatten)]
        input: HostKeyInput,
        /// Trust the fetched host key without prompting
        #[arg(short, long)]
        yes: bool,
        /// Install the gateway public key over SSH after adding the target
        #[arg(long)]
        install_gateway_key: bool,
    },
    /// Install the gateway public key on a target over SSH
    InstallKey {
        #[arg(value_name = "SLUG", value_parser = slug)]
        slug: String,
    },
    /// Remove a target
    #[command(visible_alias = "rm")]
    Remove {
        #[arg(value_name = "SLUG", value_parser = slug)]
        slug: String,
    },
    /// Test that the gateway can log in to the target over SSH
    Test {
        #[arg(value_name = "SLUG", value_parser = slug)]
        slug: String,
    },
}

#[derive(Subcommand)]
pub(super) enum Sessions {
    /// List active sessions
    #[command(visible_alias = "ls")]
    List,
    /// Disconnect one session, or all sessions of a user or target
    Kick(Selector),
}

#[derive(Args)]
#[group(required = true, multiple = false)]
pub(super) struct Selector {
    /// Disconnect a single session
    #[arg(value_name = "SESSION_ID", value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub session_id: Option<String>,
    /// Disconnect all sessions of a user
    #[arg(long, value_name = "USERNAME", value_parser = username)]
    pub user: Option<String>,
    /// Disconnect all sessions of a target
    #[arg(long, value_name = "TARGET", value_parser = slug)]
    pub target: Option<String>,
}
