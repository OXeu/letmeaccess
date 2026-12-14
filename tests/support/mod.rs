use std::{
    fs::{self},
    net::SocketAddr,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Output, Stdio},
    time::Duration,
};

use letmeaccess::protocol::{AccessGrantView, KeyView, StatusView, TargetView};
use serde::de::DeserializeOwned;
use tokio::{
    process::{Child, Command},
    time::{sleep, timeout},
};
use uuid::Uuid;

pub const CONFIG: &str = "gateway.yaml";
pub const DEADLINE: Duration = Duration::from_secs(10);

pub struct Fixture {
    pub dir: PathBuf,
    pub socket: PathBuf,
    socket_dir: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.dir).expect("clean up the test directory");
        let _ = fs::remove_dir_all(&self.socket_dir);
    }
}

pub async fn run(command: &mut Command) -> Output {
    timeout(Duration::from_secs(20), command.kill_on_drop(true).output())
        .await
        .expect("子进程未在 20 秒内退出")
        .expect("执行子进程")
}

pub fn check_code(output: &Output, code: i32) {
    assert_eq!(
        output.status.code(),
        Some(code),
        "标准错误输出为 {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Port 0 lets the kernel pick a unique port atomically when the daemon binds,
/// avoiding the reuse race of "bind, drop, hand the port to a child".
pub fn free_address() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

impl Fixture {
    pub fn new() -> Self {
        let parent =
            Path::new(env!("CARGO_MANIFEST_DIR")).join(".cache/agent-work/letmeaccess-tests");
        fs::create_dir_all(&parent).unwrap();
        let dir = parent.join(Uuid::new_v4().to_string());
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        // Unix socket paths are limited to ~104 bytes (macOS) so keep them short.
        let socket_dir = PathBuf::from(format!("/tmp/lma-{:016x}", Uuid::new_v4().as_u64_pair().0));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&socket_dir)
            .unwrap();
        let socket = socket_dir.join("s");
        Self {
            dir,
            socket,
            socket_dir,
        }
    }

    pub fn command(&self, program: &str) -> Command {
        let mut cmd = Command::new(program);
        cmd.current_dir(&self.dir)
            .env("TMPDIR", &self.dir)
            .env_remove("LETMEACCESS_CONFIG")
            .env_remove("LETMEACCESS_SOCK")
            .env_remove("LETMEACCESS_LISTEN")
            .stdin(Stdio::null())
            .kill_on_drop(true);
        cmd
    }

    pub fn cli(&self, args: &[&str]) -> Command {
        let mut cmd = self.command(env!("CARGO_BIN_EXE_letmeaccess"));
        cmd.arg("--socket").arg(&self.socket).args(args);
        cmd
    }

    pub async fn json<T: DeserializeOwned>(&self, args: &[&str]) -> T {
        let output = run(self.cli(args).arg("--json")).await;
        check_code(&output, 0);
        serde_json::from_slice(&output.stdout).expect("标准输出应仅包含一份符合命令格式的 JSON")
    }

    pub async fn init(&self) {
        for action in ["init", "validate"] {
            let output = run(&mut self.cli(&[action, "--config", CONFIG])).await;
            check_code(&output, 0);
        }
    }

    pub fn daemon(&self, address: SocketAddr) -> Command {
        let mut cmd = self.command(env!("CARGO_BIN_EXE_letmeaccessd"));
        cmd.env("RUST_LOG", "error")
            .args(["--config", CONFIG, "--listen"])
            .arg(address.to_string())
            .arg("--socket")
            .arg(&self.socket);
        cmd
    }

    pub async fn start(&self) -> Child {
        let address = free_address();
        let mut child = self.daemon(address).stdout(Stdio::null()).spawn().unwrap();
        timeout(DEADLINE, async {
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    panic!("letmeaccessd 在就绪前退出，退出状态为 {status}");
                }
                if self.socket.try_exists().expect("检查控制套接字路径") {
                    let output = run(&mut self.cli(&["status", "--json"])).await;
                    if output.status.success() {
                        let status: StatusView = serde_json::from_slice(&output.stdout).unwrap();
                        assert_eq!(Some(status.pid), child.id());
                        let bound: SocketAddr = status.listen.parse().unwrap();
                        assert_eq!(bound.ip(), address.ip());
                        assert_ne!(bound.port(), 0);
                        assert_eq!(Path::new(&status.socket_path), self.socket);
                        return;
                    }
                }
                sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .expect("等待 letmeaccessd 控制套接字就绪超时");
        child
    }

    pub async fn stop(&self, mut child: Child) {
        let pid = child.id().expect("网关应处于运行状态");
        let signal = run(self.command("kill").arg("-TERM").arg(pid.to_string())).await;
        check_code(&signal, 0);
        let status = timeout(DEADLINE, child.wait())
            .await
            .expect("letmeaccessd 收到 SIGTERM 后未退出")
            .unwrap();
        assert!(status.success(), "网关退出状态为 {status}");
        assert!(
            !self.socket.try_exists().unwrap(),
            "网关退出后应删除控制套接字"
        );
    }

    pub async fn keygen(&self, name: &str) -> String {
        let output = run(self
            .command("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "", "-f", name]))
        .await;
        check_code(&output, 0);
        fs::read_to_string(self.dir.join(format!("{name}.pub")))
            .unwrap()
            .trim()
            .to_owned()
    }

    pub async fn add_key(&self) -> KeyView {
        self.json(&[
            "keys",
            "add",
            "alice",
            "--label",
            "开发机",
            "--key-file",
            "alice.pub",
        ])
        .await
    }

    pub async fn grant(&self, target: &str) -> Vec<AccessGrantView> {
        self.json(&["access", "grant", "alice", target]).await
    }

    pub async fn add_target(&self, slug: &str, port: u16, host_key: &str) -> TargetView {
        self.json(&[
            "targets",
            "add",
            slug,
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--user",
            "remote",
            "--host-key",
            host_key,
        ])
        .await
    }
}

/// Only serve /bob.keys. A connection closed without a request stops the thread.
pub struct Github {
    address: SocketAddr,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Github {
    pub fn start(first: &str, second: &str) -> Self {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind(free_address()).unwrap();
        let address = listener.local_addr().unwrap();
        let keys = format!("# bob\n{first}\n\n{second}\n");
        let thread = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                stream.set_read_timeout(Some(DEADLINE)).unwrap();
                let mut lines = BufReader::new(&stream).lines();
                let Some(request) = lines.next() else { break };
                let found = request.unwrap().starts_with("GET /bob.keys ");
                for line in lines {
                    if line.unwrap().is_empty() {
                        break;
                    }
                }
                let (status, body) = if found {
                    ("200 OK", keys.as_str())
                } else {
                    ("404 Not Found", "")
                };
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        Self {
            address,
            thread: Some(thread),
        }
    }

    pub async fn run(&self, test: &Fixture, args: &[&str]) -> Output {
        run(test
            .cli(args)
            .env(
                "LETMEACCESS_GITHUB_BASE_URL",
                format!("http://{}///", self.address),
            )
            .env("no_proxy", "127.0.0.1"))
        .await
    }
}

impl Drop for Github {
    fn drop(&mut self) {
        drop(std::net::TcpStream::connect(self.address));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
