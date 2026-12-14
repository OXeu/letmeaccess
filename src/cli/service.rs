use std::env;
use std::fmt::Write;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

use super::args::{InstallArgs, Service, ServiceArgs, UninstallArgs, UnitArgs};
use super::commands::Output;
use crate::{config, i18n::t, tr_fmt};

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Scope {
    User,
    System,
}

impl Scope {
    fn label(self) -> &'static str {
        match self {
            Self::User => t("user", "用户级"),
            Self::System => t("system", "系统级"),
        }
    }

    fn unit_dir(self) -> Result<PathBuf> {
        match self {
            Self::System => Ok("/etc/systemd/system".into()),
            Self::User => config::absolute_env("XDG_CONFIG_HOME")
                .or_else(|| config::absolute_env("HOME").map(|home| home.join(".config")))
                .map(|dir| dir.join("systemd/user"))
                .context(t(
                    "Set XDG_CONFIG_HOME or HOME to an absolute path for user services",
                    "请将 XDG_CONFIG_HOME 或 HOME 设为绝对路径以使用用户级服务",
                )),
        }
    }

    fn systemctl(self, args: &[&str]) -> Result<()> {
        let mut command = Command::new("systemctl");
        if self == Self::User {
            command.arg("--user");
        }
        let output = command
            .args(args)
            .output()
            .context(t("Cannot run systemctl", "无法运行 systemctl"))?;
        if !output.status.success() {
            let action = args.join(" ");
            let status = output.status;
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = stderr.trim();
            bail!(tr_fmt!(
                "systemctl {action} failed ({status}). {detail}",
                "systemctl {action} 执行失败（{status}）。{detail}"
            ));
        }
        Ok(())
    }
}

fn absolute(path: &Path) -> Result<PathBuf> {
    let path = std::path::absolute(path)
        .with_context(|| tr_fmt!("Cannot resolve path {}", "无法解析路径 {}", path.display()))?;
    ensure!(
        path.to_str().is_some_and(|s| !s.contains(char::is_control)),
        tr_fmt!(
            "Use a UTF-8 path without control characters for systemd. Invalid path {:?}",
            "systemd 路径必须使用 UTF-8 编码且不能含控制字符。无效路径 {:?}",
            path
        )
    );
    Ok(path)
}

#[derive(Serialize)]
struct UnitFile {
    service_name: String,
    scope: Scope,
    unit_path: PathBuf,
}

impl UnitFile {
    fn resolve(args: ServiceArgs, dir: Option<PathBuf>) -> Result<Self> {
        let scope = if args.scope.system || (!args.scope.user && config::is_root()) {
            Scope::System
        } else {
            Scope::User
        };
        let dir = match dir {
            Some(dir) => absolute(&dir)?,
            None => scope.unit_dir()?,
        };
        let unit_path = dir.join(format!("{}.service", args.name));
        Ok(Self {
            service_name: args.name,
            scope,
            unit_path,
        })
    }

    fn filename(&self) -> String {
        format!("{}.service", self.service_name)
    }
}

fn daemon_binary(binary: Option<PathBuf>, installing: bool) -> Result<PathBuf> {
    if let Some(path) = binary {
        return absolute(&path);
    }
    let sibling = env::current_exe()
        .context(t(
            "Cannot locate the current executable. Pass --binary",
            "无法定位当前可执行文件，请使用 --binary 指定路径",
        ))?
        .with_file_name("letmeaccessd");
    if sibling.is_file() {
        return absolute(&sibling);
    }
    if let Some(paths) = env::var_os("PATH")
        && let Some(path) = env::split_paths(&paths)
            .map(|dir| dir.join("letmeaccessd"))
            .find(|path| {
                path.metadata()
                    .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            })
    {
        return absolute(&path);
    }
    ensure!(
        !installing,
        t(
            "cannot find letmeaccessd; pass --binary",
            "找不到 letmeaccessd，请使用 --binary 指定路径",
        )
    );
    absolute(&sibling)
}

#[derive(Serialize)]
pub(super) struct UnitSpec {
    #[serde(flatten)]
    file: UnitFile,
    binary: PathBuf,
    config_path: PathBuf,
    socket_path: PathBuf,
    #[serde(skip)]
    listen: Option<String>,
    #[serde(skip)]
    run_as: Option<String>,
}

impl UnitSpec {
    pub(super) fn resolve(
        args: UnitArgs,
        socket: Option<&Path>,
        dir: Option<PathBuf>,
        installing: bool,
    ) -> Result<Self> {
        let file = UnitFile::resolve(args.service, dir)?;
        let system = file.scope == Scope::System;
        ensure!(
            system || args.run_as.is_none(),
            t(
                "--run-as requires a system service. Use --system",
                "--run-as 仅适用于系统级服务，请使用 --system",
            )
        );
        let config_path = args.config.unwrap_or_else(|| {
            if system {
                config::SYSTEM_CONFIG_PATH.into()
            } else {
                config::user_config_path()
            }
        });
        let socket_path = socket.map(Path::to_owned).unwrap_or_else(|| {
            if system {
                config::SYSTEM_SOCKET_PATH.into()
            } else {
                config::user_socket_path()
            }
        });
        let config_path = absolute(&config_path)?;
        let socket_path = absolute(&socket_path)?;
        ensure!(
            config_path.file_name().is_some() && socket_path.file_name().is_some(),
            t(
                "Specify file names for --config and --socket",
                "请为 --config 和 --socket 指定文件名",
            )
        );
        Ok(Self {
            file,
            binary: daemon_binary(args.binary, installing)?,
            config_path,
            socket_path,
            listen: args.listen,
            run_as: args.run_as,
        })
    }

    fn runtime_directory(&self) -> bool {
        self.socket_path
            .parent()
            .is_some_and(|dir| dir.starts_with("/run/letmeaccess"))
    }

    // systemd creates and chowns /etc/letmeaccess for the service user.
    fn config_directory(&self) -> bool {
        self.config_path
            .parent()
            .is_some_and(|dir| dir.starts_with("/etc/letmeaccess"))
    }

    // ReadWritePaths entries must exist when systemd sets up the service.
    fn writable_dirs(&self) -> impl Iterator<Item = &Path> {
        let config = self
            .config_path
            .parent()
            .filter(|_| !self.config_directory());
        let socket = self
            .socket_path
            .parent()
            .filter(|dir| !self.runtime_directory() && Some(*dir) != config);
        config.into_iter().chain(socket)
    }
}

fn quote_unit_word(value: &str) -> String {
    let safe = value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/._:@%+=,-".contains(&b));
    let value = value.replace('%', "%%");
    if safe && !value.is_empty() {
        value
    } else {
        format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

fn quote_exec_arg(value: &str) -> String {
    // Only Exec directives expand environment variables.
    quote_unit_word(value).replace('$', "$$")
}

pub(super) fn render_unit(spec: &UnitSpec) -> String {
    let binary = quote_exec_arg(&spec.binary.to_string_lossy());
    let config = quote_exec_arg(&spec.config_path.to_string_lossy());
    let socket = quote_exec_arg(&spec.socket_path.to_string_lossy());
    let mut unit = format!(
        "[Unit]\n\
         Description=letmeaccess SSH bastion gateway\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         ExecStart={binary} --config {config} --socket {socket}"
    );
    if let Some(listen) = &spec.listen {
        write!(unit, " --listen {}", quote_exec_arg(listen)).unwrap();
    }
    unit.push_str(
        " --init-if-missing\n\
        ExecReload=/bin/kill -HUP $MAINPID\n\
        Restart=on-failure\n\
        RestartSec=3\n",
    );
    let target = match spec.file.scope {
        Scope::User => "default.target",
        Scope::System => {
            if let Some(user) = &spec.run_as {
                writeln!(unit, "User={user}").unwrap();
            }
            if spec.runtime_directory() {
                unit.push_str("RuntimeDirectory=letmeaccess\nRuntimeDirectoryMode=0700\n");
            }
            if spec.config_directory() {
                unit.push_str(
                    "ConfigurationDirectory=letmeaccess\nConfigurationDirectoryMode=0700\n",
                );
            }
            unit.push_str("NoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\n");
            let dirs: Vec<_> = spec
                .writable_dirs()
                .map(|dir| quote_unit_word(&dir.to_string_lossy()))
                .collect();
            if !dirs.is_empty() {
                writeln!(unit, "ReadWritePaths={}", dirs.join(" ")).unwrap();
            }
            "multi-user.target"
        }
    };
    writeln!(unit, "\n[Install]\nWantedBy={target}").unwrap();
    unit
}

#[derive(Serialize)]
struct Preview {
    #[serde(flatten)]
    file: UnitFile,
    content: String,
}

#[derive(Serialize)]
struct Installed {
    #[serde(flatten)]
    spec: UnitSpec,
    enabled: bool,
    started: bool,
}

impl Installed {
    fn human(&self) -> String {
        let file = &self.spec.file;
        let mut text = tr_fmt!(
            "Installed systemd service {} ({}) at {}",
            "已安装 systemd 服务 {}（{}），配置文件位于 {}",
            file.service_name,
            file.scope.label(),
            file.unit_path.display()
        );
        if !self.spec.config_path.exists() {
            text.push_str(&tr_fmt!(
                "\nOn first start, --init-if-missing will create the config file {}",
                "\n首次启动时，--init-if-missing 将创建配置文件 {}",
                self.spec.config_path.display()
            ));
        }
        if file.scope == Scope::System
            && let Some(user) = &self.spec.run_as
            && !self.spec.config_directory()
            && let Some(dir) = self.spec.config_path.parent()
        {
            text.push_str(&tr_fmt!(
                "\nThe service runs as {user}. Make sure it can write {dir}, e.g. sudo install -d -m 0700 -o {user} {dir}",
                "\n服务将以 {user} 身份运行，请确保它可写入 {dir}，例如 sudo install -d -m 0700 -o {user} {dir}",
                dir = dir.display()
            ));
        }
        text
    }
}

fn require_root(
    scope: Scope,
    unit_dir: &Option<PathBuf>,
    no_systemctl: bool,
    installing: bool,
) -> Result<()> {
    if scope == Scope::System && !config::is_root() && unit_dir.is_none() && !no_systemctl {
        bail!(if installing {
            t(
                "Installing a system service requires root privileges. Re-run with sudo, or use --user for a user service",
                "安装系统级服务需要 root 权限。请使用 sudo 重新运行，或改用 --user 安装用户级服务",
            )
        } else {
            t(
                "Removing a system service requires root privileges. Re-run with sudo, or use --user for a user service",
                "移除系统级服务需要 root 权限。请使用 sudo 重新运行，或改用 --user 移除用户级服务",
            )
        });
    }
    Ok(())
}

fn install(args: InstallArgs, socket: Option<&Path>) -> Result<Installed> {
    let spec = UnitSpec::resolve(args.unit, socket, args.unit_dir.clone(), true)?;
    let scope = spec.file.scope;
    require_root(scope, &args.unit_dir, args.no_systemctl, true)?;
    if !args.no_systemctl {
        ensure!(
            spec.binary.is_file(),
            tr_fmt!(
                "Cannot find letmeaccessd at {}. Check --binary",
                "在 {} 找不到 letmeaccessd，请检查 --binary",
                spec.binary.display()
            )
        );
        if scope == Scope::System && config::is_root() {
            for dir in spec.writable_dirs() {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)
                    .with_context(|| {
                        tr_fmt!(
                            "Cannot create service directory {}",
                            "无法创建服务目录 {}",
                            dir.display()
                        )
                    })?;
            }
        }
    }

    let path = &spec.file.unit_path;
    config::write_file_atomic_with_mode(path, render_unit(&spec).as_bytes(), true, 0o644)
        .with_context(|| {
            tr_fmt!(
                "Cannot write systemd unit {}",
                "无法写入 systemd 服务配置文件 {}",
                path.display()
            )
        })?;
    let enabled = !args.no_systemctl && !args.no_enable;
    let started = !args.no_systemctl && !args.no_start;
    if !args.no_systemctl {
        let name = spec.file.filename();
        let systemctl = |args: &[&str]| {
            scope.systemctl(args).context(t(
                "The unit file was written. For future installs, use --no-systemctl to only write the unit file",
                "已写入服务配置文件。下次安装时可使用 --no-systemctl 仅写入服务配置文件",
            ))
        };
        systemctl(&["daemon-reload"])?;
        match (enabled, started) {
            (true, true) => systemctl(&["enable", "--now", &name])?,
            (true, false) => systemctl(&["enable", &name])?,
            (false, true) => systemctl(&["start", &name])?,
            (false, false) => {}
        }
    }
    Ok(Installed {
        spec,
        enabled,
        started,
    })
}

fn uninstall(args: UninstallArgs) -> Result<UnitFile> {
    let file = UnitFile::resolve(args.service, args.unit_dir.clone())?;
    require_root(file.scope, &args.unit_dir, args.no_systemctl, false)?;
    if !args.no_systemctl {
        let _ = file
            .scope
            .systemctl(&["disable", "--now", &file.filename()]);
    }
    if let Err(error) = fs::remove_file(&file.unit_path) {
        let path = file.unit_path.display();
        if error.kind() == ErrorKind::NotFound {
            bail!(tr_fmt!(
                "Systemd unit file {path} does not exist",
                "systemd 服务配置文件 {path} 不存在"
            ));
        }
        return Err(error).context(tr_fmt!(
            "Cannot remove systemd unit {path}",
            "无法移除 systemd 服务配置文件 {path}"
        ));
    }
    if !args.no_systemctl {
        let reload = match file.scope {
            Scope::User => "systemctl --user daemon-reload",
            Scope::System => "systemctl daemon-reload",
        };
        file.scope.systemctl(&["daemon-reload"]).with_context(|| {
            tr_fmt!(
                "The unit file was removed. Run {reload} when systemd is available",
                "已移除服务配置文件。请在 systemd 可用时运行 {reload}"
            )
        })?;
    }
    Ok(file)
}

pub(super) fn execute(action: Service, socket: Option<&Path>, output: &Output) -> Result<()> {
    match action {
        Service::Unit(args) => {
            let spec = UnitSpec::resolve(args, socket, None, false)?;
            let content = render_unit(&spec);
            let preview = Preview {
                file: spec.file,
                content,
            };
            output.show(&preview, |unit| {
                unit.content.trim_end_matches('\n').to_owned()
            })
        }
        Service::Install(args) => output.show(&install(args, socket)?, Installed::human),
        Service::Uninstall(args) => output.show(&uninstall(args)?, |file| {
            tr_fmt!(
                "Removed systemd service {} ({}) at {}",
                "已移除 systemd 服务 {}（{}），配置文件位于 {}",
                file.service_name,
                file.scope.label(),
                file.unit_path.display()
            )
        }),
    }
}
