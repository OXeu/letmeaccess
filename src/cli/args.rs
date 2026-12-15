use std::path::PathBuf;

use clap::{
    ArgAction, Args, ColorChoice, CommandFactory, FromArgMatches, Parser, Subcommand,
    parser::ValueSource,
};

use crate::i18n::{self, Locale, t};
use crate::validation::{
    parse_duration_secs, validate_github_username, validate_port, validate_remote_username,
    validate_ssh_username, validate_target_pattern, validate_target_slug,
};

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

const COMMANDS: usize = 0;
const POSITIONALS: usize = 1;
const OPTIONS: usize = 2;

fn template(index: usize) -> &'static str {
    t(SECTIONS_EN[index], SECTIONS_ZH[index])
}

impl Cli {
    pub fn parse_args(
        args: impl IntoIterator<Item = std::ffi::OsString>,
    ) -> clap::error::Result<Self> {
        let matches = Self::command().try_get_matches_from(args)?;
        let mut cli = Self::from_arg_matches(&matches)?;
        cli.socket_explicit = matches.value_source("socket") != Some(ValueSource::DefaultValue);
        Ok(cli)
    }
}

fn checked(
    validate: fn(&str) -> Result<(), String>,
) -> impl Fn(&str) -> Result<String, String> + Clone {
    move |value| validate(value).map(|()| value.to_owned())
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

// Keep both translations next to each other. Clap still derives all parsing,
// value validation, group conflicts, aliases and help from the same fields.
macro_rules! options {
    ($($(#[$group:meta])* $name:ident {
        $($id:ident: $ty:ty, $attr:ident $args:tt $(=> $en:literal, $zh:literal)?;)*
    })*) => {
        $(#[derive(Args)]
        $(#[$group])*
        pub(super) struct $name {
            $(#[$attr $args] $(#[arg(help = t($en, $zh))])? pub $id: $ty,)*
        })*
    };
}

macro_rules! commands {
    ($($name:ident {
        $($kind:ident $(($data:ty))? $({$($fields:tt)*})? $([$($attr:tt)*])?
            => $layout:ident, $en:literal, $zh:literal;)*
    })*) => {
        $(#[derive(Subcommand)]
        pub(super) enum $name {
            $(#[command(about = t($en,$zh), help_template = template($layout),
                subcommand_value_name = t("COMMAND","命令") $(,$($attr)*)?)]
            $kind $(($data))? $({$($fields)*})?,)*
        })*
    };
}

#[derive(Parser)]
#[command(name = "letmeaccess", about = t("Manage the letmeaccess SSH gateway","管理 letmeaccess SSH 网关"),
    help_template = template(COMMANDS), subcommand_value_name = t("COMMAND","命令"),color = ColorChoice::Never,
    disable_help_subcommand = true, disable_help_flag = true)]
pub(super) struct Cli {
    #[arg(short, long, global = true, env = "LETMEACCESS_SOCK", hide_env_values = true,
        default_value_os_t = crate::config::default_socket_path(), value_name = t("PATH", "路径"),
        help = t("Control socket path", "控制套接字路径"))]
    pub socket: PathBuf,
    #[arg(skip)]
    pub socket_explicit: bool,
    #[arg(long, global = true, help = t("Print results as JSON", "以 JSON 输出结果"))]
    pub json: bool,
    #[arg(long, global = true, env = "LETMEACCESS_LANG", hide_env_values = true,
        value_name = t("LANG", "语言"), value_parser = i18n::parse_explicit, help = t("Output language: en or zh", "输出语言：en 或 zh"))]
    pub lang: Option<Locale>,
    #[arg(short, long, global = true, action = ArgAction::Help, help = t("Show help", "查看帮助"))]
    pub help: Option<bool>,
    #[command(subcommand)]
    pub command: Action,
}

options! {
    ShareArgs {
        target: String, arg(value_name = t("TARGET", "目标标识"), value_parser = checked(validate_target_slug))
            => "Target slug to share", "要分享的目标标识";
        github: String, arg(long, value_name = t("GH_USER", "GitHub用户名"), value_parser = checked(validate_github_username))
            => "Import SSH public keys from a GitHub account", "从 GitHub 用户账号导入 SSH 公钥";
        username: Option<String>, arg(long = "as", value_name = t("USERNAME", "用户名"))
            => "Gateway username (defaults to the lowercase GitHub username)", "网关用户名，默认为小写 GitHub 用户名";
        user: Option<String>, arg(long, value_name = t("REMOTE_USER", "远端用户"), value_parser = validate_remote_username)
            => "Remote login user (defaults to the target's username)", "指定远端登录用户，省略时使用目标的默认用户";
        expires: Expiry, arg(long, default_value = "never", value_name = t("DURATION", "时长"))
            => "Grant duration, e.g. 30s, 15m, 1h30m, 7d, 1w or never", "授权时长，例如 30s、15m、1h30m、7d、1w，never 表示永不过期";
    }
    ConfigFile {
        config: PathBuf, arg(long, default_value_os_t = crate::config::default_config_path(), value_name = t("PATH", "路径"))
            => "YAML config file path", "YAML 配置文件路径";
    }
    #[group(multiple = false)]
    ScopeArgs {
        user: bool, arg(long)
            => "Use the current user's systemd service", "使用当前用户的 systemd 服务";
        system: bool, arg(long)
            => "Use a system-wide systemd service", "使用系统级 systemd 服务";
    }
    ServiceArgs {
        scope: ScopeArgs, command(flatten);
        name: String, arg(long, default_value = "letmeaccess", value_parser = service_name, value_name = t("NAME", "名称"))
            => "Service name without the .service suffix", "服务名称，不含 .service 后缀";
    }
    UnitArgs {
        service: ServiceArgs, command(flatten);
        config: Option<PathBuf>, arg(long, value_name = t("PATH", "路径"))
            => "YAML config file path", "YAML 配置文件路径";
        listen: Option<String>, arg(long, value_name = t("HOST:PORT", "主机:端口"), value_parser = listen_address)
            => "SSH listen address", "SSH 监听地址";
        binary: Option<PathBuf>, arg(long, value_name = t("PATH", "路径"))
            => "Path to the letmeaccessd executable", "letmeaccessd 可执行文件路径";
        run_as: Option<String>, arg(long, value_name = t("USER", "用户名"), conflicts_with = "user", value_parser = run_as_user)
            => "User to run the system service as", "运行系统级服务的用户";
    }
    InstallArgs {
        unit: UnitArgs, command(flatten);
        unit_dir: Option<PathBuf>, arg(long, value_name = t("PATH", "路径"))
            => "Directory for the systemd unit file", "systemd 服务配置文件所在目录";
        no_enable: bool, arg(long)
            => "Skip enabling the service at boot or login", "不设置服务自动启动";
        no_start: bool, arg(long)
            => "Skip starting the service immediately", "不立即启动服务";
        no_systemctl: bool, arg(long)
            => "Only write the unit file without calling systemctl", "仅操作服务配置文件，不调用 systemctl";
    }
    UninstallArgs {
        service: ServiceArgs, command(flatten);
        unit_dir: Option<PathBuf>, arg(long, value_name = t("PATH", "路径"))
            => "Directory for the systemd unit file", "systemd 服务配置文件所在目录";
        no_systemctl: bool, arg(long)
            => "Only remove the unit file without calling systemctl", "仅操作服务配置文件，不调用 systemctl";
    }
    #[group(required = true, multiple = false)]
    KeyInput {
        key: Option<String>, arg(long, value_name = t("PUBKEY", "公钥"))
            => "One-line OpenSSH public key", "单行 OpenSSH 公钥";
        key_file: Option<PathBuf>, arg(long, value_name = t("PATH|-", "路径或-"))
            => "Read the public key from a file, or - for stdin", "读取公钥文件，使用 - 从标准输入读取";
    }
    #[group(required = true, multiple = false)]
    AddKeyInput {
        key: Option<String>, arg(long, value_name = t("PUBKEY", "公钥"))
            => "One-line OpenSSH public key", "单行 OpenSSH 公钥";
        key_file: Option<PathBuf>, arg(long, value_name = t("PATH|-", "路径或-"))
            => "Import one or more public keys from a file, or - for stdin", "从文件导入一个或多个公钥，使用 - 从标准输入读取";
        github: Option<String>, arg(long, value_name = t("GH_USER", "GitHub用户名"), value_parser = checked(validate_github_username))
            => "Import SSH public keys from a GitHub account", "从 GitHub 用户账号导入 SSH 公钥";
    }
    #[group(required = true, multiple = false)]
    HostKeyInput {
        host_key: Option<String>, arg(long, value_name = t("PUBKEY", "公钥"))
            => "Verified OpenSSH host public key or ssh-keyscan output", "已核实的 OpenSSH 主机公钥或 ssh-keyscan 输出";
        host_key_file: Option<PathBuf>, arg(long, value_name = t("PATH|-", "路径或-"))
            => "Read a host key or ssh-keyscan output from a file, or - for stdin", "读取主机公钥文件或 ssh-keyscan 输出，使用 - 从标准输入读取";
        fetch_host_key: bool, arg(long)
            => "Fetch the SSH host key from the target and verify its fingerprint", "从目标获取 SSH 主机公钥并核实指纹";
    }
    #[group(required = true, multiple = false)]
    Selector {
        session_id: Option<String>, arg(value_name = t("SESSION_ID", "会话ID"), value_parser = clap::builder::NonEmptyStringValueParser::new())
            => "Disconnect a single session", "断开单个会话";
        user: Option<String>, arg(long, value_name = t("USERNAME", "用户名"), value_parser = checked(validate_ssh_username))
            => "Disconnect all sessions of a user", "断开用户的全部会话";
        target: Option<String>, arg(long, value_name = t("TARGET", "目标标识"), value_parser = checked(validate_target_slug))
            => "Disconnect all sessions of a target", "断开目标的全部会话";
    }
}

commands! {
    Action {
        Status => OPTIONS,
            "Show gateway status", "查看网关状态";
        GatewayKey => OPTIONS,
            "Show the gateway client public key and fingerprint; add the key to the target's authorized_keys", "查看网关客户端公钥和指纹，将公钥添加到目标主机的 authorized_keys";
        Reload => OPTIONS,
            "Reload the gateway configuration", "重新加载网关配置";
        Users => OPTIONS,
            "List users, key counts, and granted targets", "列出用户、公钥数量和已授权目标";
        Share(ShareArgs) => POSITIONALS,
            "Import GitHub keys and share access to a target", "导入 GitHub 公钥并分享目标访问权限";
        Keys(Keys) [subcommand, visible_alias = "key"] => COMMANDS,
            "Manage user public keys", "管理用户公钥";
        Access(Access) [subcommand] => COMMANDS,
            "Manage user access to targets", "管理用户的目标访问权限";
        Targets(Targets) [subcommand, visible_alias = "target"] => COMMANDS,
            "Manage upstream targets", "管理上游目标";
        Verify {
            #[arg(value_name = t("USERNAME", "用户名"), value_parser = checked(validate_ssh_username))]
            username: String,
            #[command(flatten)]
            input: KeyInput,
            #[arg(long, value_name = t("TARGET", "目标标识"), value_parser = checked(validate_target_slug), help = t("Also check access to this target", "同时检查目标"))]
            target: Option<String>,
        } [visible_alias = "check"] => POSITIONALS,
            "Check key authorization. Exit code 0 allowed, 1 denied, 2 error", "检查公钥授权。允许时返回 0，拒绝时返回 1，出错时返回 2";
        Sessions(Sessions) [subcommand, visible_alias = "session"] => COMMANDS,
            "Manage active sessions", "管理当前会话";
        Init {
            #[command(flatten)]
            file: ConfigFile,
            #[arg(long, default_value = "127.0.0.1:2222", value_name = t("HOST:PORT", "主机:端口"), help = t("SSH listen address", "SSH 监听地址"))]
            listen: String,
            #[arg(long, help = t("Overwrite an existing config file", "覆盖已有配置文件"))]
            force: bool,
        } => OPTIONS,
            "Create a sample config offline; relative paths resolve from the config directory", "离线创建示例配置，相对路径以配置文件所在目录为准";
        Validate(ConfigFile) => OPTIONS,
            "Check the config offline and count users, keys, and targets", "离线检查配置，统计用户、公钥和目标数量";
        Service(Service) [subcommand] => COMMANDS,
            "Manage the letmeaccessd systemd service", "管理 letmeaccessd 的 systemd 服务";
    }
    Service {
        Unit(UnitArgs) => OPTIONS,
            "Print the systemd unit without installing", "打印生成的 systemd 服务配置而不安装";
        Install(InstallArgs) => OPTIONS,
            "Install and start a systemd service for letmeaccessd", "安装并启动 letmeaccessd 的 systemd 服务";
        Uninstall(UninstallArgs) => OPTIONS,
            "Stop and remove the letmeaccessd systemd service", "停止并移除 letmeaccessd 的 systemd 服务";
    }
    Keys {
        List {
            #[arg(value_name = t("USERNAME", "用户名"), value_parser = checked(validate_ssh_username))]
            username: Option<String>,
        } [visible_alias = "ls"] => POSITIONALS,
            "List keys, optionally for one user", "列出公钥，可按用户名筛选";
        Add {
            #[arg(value_name = t("USERNAME", "用户名"), value_parser = checked(validate_ssh_username))]
            username: String,
            #[arg(long, value_name = t("NAME", "名称"), required_unless_present = "github", help = t("Key label (required unless --github sets it to github:<user>)", "公钥标签（必填，使用 --github 时默认为 github:<用户名>）"))]
            label: Option<String>,
            #[command(flatten)]
            input: AddKeyInput,
            #[arg(long, value_name = "ID", help = t("Key ID (generated if omitted)", "指定公钥 ID，省略时自动生成"))]
            id: Option<String>,
        } => POSITIONALS,
            "Add a public key for a user", "为用户添加公钥";
        Remove {
            #[arg(value_name = t("USERNAME", "用户名"), value_parser = checked(validate_ssh_username))]
            username: String,
            #[arg(value_name = t("ID|FINGERPRINT", "ID或指纹"))]
            key: String,
        } [visible_alias = "rm"] => POSITIONALS,
            "Remove a key by ID or SHA256 fingerprint", "根据公钥 ID 或 SHA256 指纹移除公钥";
    }
    Access {
        List {
            #[arg(value_name = t("USERNAME", "用户名"), value_parser = checked(validate_ssh_username))]
            username: Option<String>,
        } [visible_alias = "ls"] => POSITIONALS,
            "List access grants, optionally for one user", "列出目标授权，可按用户名筛选";
        Grant {
            #[arg(value_name = t("USERNAME", "用户名"), value_parser = checked(validate_ssh_username))]
            username: String,
            #[arg(value_name = t("TARGET", "目标"), required = true, num_args = 1.., value_parser = checked(validate_target_pattern), help = t("Target slugs or '*' for all targets", "目标标识，或使用 '*' 表示所有目标"))]
            targets: Vec<String>,
            #[arg(long, value_name = t("REMOTE_USER", "远端用户"), value_parser = validate_remote_username, help = t("Remote login user (defaults to the target's username)", "指定远端登录用户，省略时使用目标的默认用户"))]
            user: Option<String>,
            #[arg(long, default_value = "never", value_name = t("DURATION", "时长"), help = t("Grant duration, e.g. 30s, 15m, 1h30m, 7d, 1w or never", "授权时长，例如 30s、15m、1h30m、7d、1w，never 表示永不过期"))]
            expires: Expiry,
        } [visible_alias = "add"] => POSITIONALS,
            "Grant or update a user's access to targets", "授予或更新用户的目标访问权限";
        Revoke {
            #[arg(value_name = t("USERNAME", "用户名"), value_parser = checked(validate_ssh_username))]
            username: String,
            #[arg(value_name = t("TARGET", "目标"), required = true, num_args = 1.., value_parser = checked(validate_target_pattern), help = t("Target slugs or '*' for all targets", "目标标识，或使用 '*' 表示所有目标"))]
            targets: Vec<String>,
        } [visible_alias = "rm"] => POSITIONALS,
            "Revoke a user's access to targets", "撤销用户的目标访问权限";
    }
    Targets {
        List [visible_alias = "ls"] => OPTIONS,
            "List targets", "列出目标";
        Add {
            #[arg(value_name = t("SLUG", "目标标识"), value_parser = checked(validate_target_slug))]
            slug: String,
            #[arg(long, value_name = t("HOST", "主机"), value_parser = crate::validation::validate_host, help = t("Hostname or IP address", "主机名或 IP 地址"))]
            host: String,
            #[arg(long, default_value_t = 22, value_name = t("PORT", "端口"), value_parser = port, help = t("SSH port", "SSH 端口"))]
            port: u16,
            #[arg(long, default_value = "root", value_name = t("USER", "用户名"), value_parser = validate_remote_username, help = t("Login user on the target host", "目标主机上的登录用户"))]
            user: String,
            #[command(flatten)]
            input: HostKeyInput,
            #[arg(short, long, help = t("Trust the fetched host key without prompting", "信任获取的主机公钥，跳过确认"))]
            yes: bool,
            #[arg(long, help = t("Install the gateway public key over SSH after adding the target", "添加目标后通过 SSH 安装网关公钥"))]
            install_gateway_key: bool,
        } => POSITIONALS,
            "Add a target with its pinned host key", "添加目标并指定主机公钥";
        InstallKey {
            #[arg(value_name = t("SLUG", "目标标识"), value_parser = checked(validate_target_slug))]
            slug: String,
        } => POSITIONALS,
            "Install the gateway public key on a target over SSH", "通过 SSH 将网关公钥安装到目标主机";
        Remove {
            #[arg(value_name = t("SLUG", "目标标识"), value_parser = checked(validate_target_slug))]
            slug: String,
        } [visible_alias = "rm"] => POSITIONALS,
            "Remove a target", "移除目标";
        Test {
            #[arg(value_name = t("SLUG", "目标标识"), value_parser = checked(validate_target_slug))]
            slug: String,
        } => POSITIONALS,
            "Test that the gateway can log in to the target over SSH", "测试网关能否通过 SSH 登录目标";
    }
    Sessions {
        List [visible_alias = "ls"] => OPTIONS,
            "List active sessions", "列出当前会话";
        Kick(Selector) => POSITIONALS,
            "Disconnect one session, or all sessions of a user or target", "断开指定会话，或断开指定用户或目标的全部会话";
    }
}
