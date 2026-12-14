use std::path::PathBuf;

use clap::{
    ArgAction, Args, ColorChoice, Command, CommandFactory, FromArgMatches, Parser, Subcommand,
};

use crate::i18n::{self, Locale, t};
use crate::validation::{validate_port, validate_ssh_username, validate_target_slug};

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
        default_value = "./letmeaccess.sock",
        value_name = "PATH"
    )]
    pub socket: PathBuf,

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
        "users" => "列出用户和公钥数量",
        "keys" => "管理用户公钥",
        "keys list" => "列出公钥，可按用户名筛选",
        "keys add" => "为用户添加公钥",
        "keys remove" => "根据公钥 ID 或 SHA256 指纹移除公钥",
        "targets" => "管理上游目标",
        "targets list" => "列出目标",
        "targets add" => "添加目标并指定主机公钥",
        "targets remove" => "移除目标",
        "targets test" => "测试网关能否通过 SSH 登录目标",
        "verify" => "检查公钥授权。允许时返回 0，拒绝时返回 1，出错时返回 2",
        "sessions" => "管理当前会话",
        "sessions list" => "列出当前会话",
        "sessions kick" => "断开指定会话，或断开指定用户或目标的全部会话",
        "init" => "离线创建示例配置，相对路径以配置文件所在目录为准",
        "validate" => "离线检查配置，统计用户、公钥和目标数量",
        _ => return None,
    })
}

fn help_zh(path: &str, id: &str) -> Option<&'static str> {
    Some(match (path, id) {
        ("verify", "target") => "同时检查目标",
        ("sessions kick", "target") => "断开目标的全部会话",
        ("sessions kick", "user") => "断开用户的全部会话",
        ("sessions kick", "session_id") => "断开单个会话",
        ("targets add", "user") => "目标主机上的登录用户",
        ("keys add", "label") => "公钥标签",
        ("keys add", "id") => "指定公钥 ID，省略时自动生成",
        ("keys remove", "key") => return None,
        (_, "key") => "单行 OpenSSH 公钥",
        (_, "key_file") => "读取公钥文件，使用 - 从标准输入读取",
        (_, "host_key") => "已核实的 OpenSSH 主机公钥",
        (_, "host_key_file") => "读取主机公钥文件，使用 - 从标准输入读取",
        ("targets add", "host") => "主机名或 IP 地址",
        ("targets add", "port") => "SSH 端口",
        ("init", "listen") => "SSH 监听地址",
        ("init", "force") => "覆盖已有配置文件",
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
        ("keys remove", "key") => "ID或指纹",
        (_, "key") | (_, "host_key") => "公钥",
        (_, "key_file") | (_, "host_key_file") => "路径或-",
        (_, "socket") | (_, "config") => "路径",
        (_, "lang") => "语言",
        (_, "listen") => "主机:端口",
        (_, "username") | (_, "user") => "用户名",
        (_, "label") => "名称",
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
        Self::from_arg_matches(&matches)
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
    /// List users and their key counts
    Users,
    /// Manage user public keys
    #[command(subcommand, visible_alias = "key")]
    Keys(Keys),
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
}

#[derive(Args)]
pub(super) struct ConfigFile {
    /// YAML config file path
    #[arg(long, default_value = "./letmeaccess.yaml", value_name = "PATH")]
    pub config: PathBuf,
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
        /// Key label
        #[arg(long, value_name = "NAME")]
        label: String,
        #[command(flatten)]
        input: KeyInput,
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

#[derive(Args)]
#[group(required = true, multiple = false)]
pub(super) struct HostKeyInput {
    /// Verified OpenSSH host public key
    #[arg(long, value_name = "PUBKEY")]
    pub host_key: Option<String>,
    /// Read the host public key from a file, or - for stdin
    #[arg(long, value_name = "PATH|-")]
    pub host_key_file: Option<PathBuf>,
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
        #[arg(long, value_name = "HOST")]
        host: String,
        /// SSH port
        #[arg(long, default_value_t = 22, value_name = "PORT", value_parser = port)]
        port: u16,
        /// Login user on the target host
        #[arg(long, default_value = "root", value_name = "USER")]
        user: String,
        #[command(flatten)]
        input: HostKeyInput,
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
