use std::io::ErrorKind;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use russh::{
    MethodKind, MethodSet,
    keys::{Algorithm, HashAlg, PrivateKey, key::safe_rng, ssh_key::LineEnding},
    server,
};

use crate::config::write_file_atomic;

pub struct GatewayKeys {
    pub client_public_key: String,
    pub client_fingerprint: String,
    pub client_algorithm: String,
    host_key: PrivateKey,
    client_key: Arc<PrivateKey>,
}

fn load_key(path: &Path) -> Result<PrivateKey> {
    let path = std::path::absolute(path)?;
    let exists = path
        .try_exists()
        .map_err(|err| anyhow!(msg::check_key(&err, path.display())))?;
    if !exists {
        let parent = path
            .parent()
            .ok_or_else(|| anyhow!(msg::filename(path.display())))?;
        crate::config::private_dir(parent)
            .map_err(|err| anyhow!(msg::key_directory(&err, parent.display())))?;
        let generation_error =
            |err: &dyn std::fmt::Display| anyhow!(msg::generate(path.display(), err));
        let key = PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519)
            .map_err(|err| generation_error(&err))?;
        let encoded = key
            .to_openssh(LineEnding::LF)
            .map_err(|err| generation_error(&err))?;
        match write_file_atomic(&path, encoded.as_bytes(), false) {
            Ok(()) => {
                tracing::info!(event = "ssh_key_generated", path = %path.display());
                return Ok(key);
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
            Err(err) => return Err(generation_error(&err)),
        }
    }
    russh::keys::load_secret_key(&path, None)
        .map_err(|err| anyhow!(msg::read_key(&err, path.display())))
}

impl GatewayKeys {
    pub async fn load_or_create(host_key: &Path, client_key: &Path) -> Result<Self> {
        let host_key = load_key(host_key)?;
        let client_key = Arc::new(load_key(client_key)?);
        let mut public = client_key.public_key().clone();
        public.set_comment("");
        Ok(Self {
            client_public_key: public.to_openssh()?,
            client_fingerprint: public.fingerprint(HashAlg::Sha256).to_string(),
            client_algorithm: public.algorithm().to_string(),
            host_key,
            client_key,
        })
    }

    pub fn server_config(&self) -> Arc<server::Config> {
        let mut config = server::Config {
            keys: vec![self.host_key.clone()],
            methods: MethodSet::from(&[MethodKind::PublicKey][..]),
            auth_rejection_time: Duration::from_secs(1),
            auth_rejection_time_initial: Some(Duration::ZERO),
            inactivity_timeout: Some(Duration::from_secs(3600)),
            nodelay: true,
            channel_buffer_size: 32,
            window_size: 4 * 1024 * 1024,
            maximum_packet_size: 32768,
            ..Default::default()
        };
        config.preferred.cipher = std::borrow::Cow::Borrowed(crate::config::PREFERRED_CIPHERS);
        Arc::new(config)
    }

    pub fn client_private_key(&self) -> Arc<PrivateKey> {
        self.client_key.clone()
    }
}

messages! {
    check_key(err, path) => "Cannot check SSH key {path}. Check directory permissions. {err}", "无法检查 SSH 密钥 {path}，请检查目录权限。{err}";
    filename(path) => "Specify a file name for SSH key {path}", "请为 SSH 密钥 {path} 指定文件名";
    key_directory(err, path) => "Cannot create key directory {path}. Check write permissions. {err}", "无法创建密钥目录 {path}，请检查写入权限。{err}";
    generate(path, err) => "Cannot generate SSH key {path} ({err}). Check directory write permissions and look for a file with the same name", "生成 SSH 密钥 {path} 失败（{err}），请检查目录写入权限和同名文件";
    read_key(err, path) => "Cannot read SSH private key {path}. Check read permissions and use an unencrypted private key. {err}", "无法读取 SSH 私钥 {path}，请检查读取权限并使用未加密的私钥。{err}";
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use uuid::Uuid;

    #[test]
    fn load_key_rejects_invalid_paths_and_corrupt_private_keys() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(".cache/agent-work/letmeaccess-tests")
            .join(Uuid::new_v4().to_string());
        fs::create_dir_all(&dir).unwrap();

        assert!(load_key(Path::new("/")).is_err());

        let file_as_parent = dir.join("not-a-dir");
        fs::write(&file_as_parent, b"file").unwrap();
        assert!(load_key(&file_as_parent.join("id_ed25519")).is_err());

        let corrupt = dir.join("corrupt_key");
        fs::write(&corrupt, b"not-a-private-key\n").unwrap();
        assert!(load_key(&corrupt).is_err());

        let existing_dir = dir.join("subdir");
        fs::create_dir_all(&existing_dir).unwrap();
        assert!(load_key(&existing_dir).is_err());

        fs::remove_dir_all(dir).unwrap();
    }
}
