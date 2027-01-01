//! Disposable profile adapter and one test-only operation.
//! No application state, discovery, trust bootstrap or production services.
mod auth;
mod device;
mod protection;
mod tests;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use svs_v3_lab::packet::{self, generic_name};
use zeroize::Zeroizing;
pub type Result<T> = std::result::Result<T, &'static str>;
const MAX_FILE: u64 = 16 * 1024 * 1024;

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Peer {
    public_key: String,
    ml_dsa_root: Option<String>,
    #[serde(default)]
    recipient: Option<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    root: String,
    name: String,
    public_key: String,
    socket: Option<PathBuf>,
    peers: BTreeMap<String, Peer>,
}
struct Agent {
    dir: PathBuf,
    config: Config,
    seed: Zeroizing<[u8; 32]>,
}

fn random() -> Result<Zeroizing<[u8; 32]>> {
    let mut bytes = Zeroizing::new([0; 32]);
    getrandom::fill(bytes.as_mut()).map_err(|_| "no local entropy")?;
    Ok(bytes)
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn hash(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}
fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|_| "serialization failed")
}
fn decode<T: DeserializeOwned>(b: &[u8]) -> Result<T> {
    serde_json::from_slice(b).map_err(|_| "invalid agent document")
}
fn id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn label(s: &str) -> bool {
    (1..=48).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}
fn private_file(path: &Path, raw: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "cannot create private file")?;
    f.write_all(raw)
        .and_then(|_| f.sync_all())
        .map_err(|_| "cannot persist private file")
}
fn load<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let file = File::open(path).map_err(|_| "missing agent file")?;
    let mut raw = Vec::new();
    file.take(MAX_FILE + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "agent file unreadable")?;
    if raw.len() as u64 > MAX_FILE {
        return Err("agent file too large");
    }
    decode(&raw)
}

impl Config {
    fn check(&self) -> Result<()> {
        generic_name(&self.root)?;
        if self.root.len() > 180
            || !label(&self.name)
            || !id(&self.public_key)
            || self.peers.len() > 12
            || self.socket.as_ref().is_some_and(|s| !s.is_absolute())
        {
            return Err("invalid agent configuration");
        }
        let mut pins = std::collections::BTreeSet::from([self.public_key.as_str()]);
        for (n, p) in &self.peers {
            if !label(n)
                || n == &self.name
                || !id(&p.public_key)
                || !pins.insert(&p.public_key)
                || p.ml_dsa_root
                    .as_deref()
                    .is_some_and(|pin| auth::parse_pin(pin).is_err())
                || p.recipient
                    .as_deref()
                    .is_some_and(|pin| pin.parse::<protection::Recipient>().is_err())
            {
                return Err("invalid peer policy");
            }
        }
        Ok(())
    }
}
impl Agent {
    /// Creates a new private, offline profile. Never replaces an existing directory.
    pub fn init(dir: &Path, name: &str, root: &str) -> Result<Config> {
        Self::init_with_protection(dir, name, root, false)
    }
    pub fn init_with_protection(
        dir: &Path,
        name: &str,
        root: &str,
        hardware: bool,
    ) -> Result<Config> {
        let seed = random()?;
        let cfg = Config {
            root: root.into(),
            name: name.into(),
            public_key: hex::encode(packet::public_key(seed.as_ref())?),
            socket: None,
            peers: BTreeMap::new(),
        };
        cfg.check()?;
        let pending = protection::NewKey::prepare(hardware)?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|_| "expected a new profile directory")?;
        private_file(&dir.join(".gitignore"), b"*\n")?;
        private_file(&dir.join("signing.seed"), seed.as_ref())?;
        pending.store(dir)?;
        private_file(
            &dir.join("agent.json"),
            &serde_json::to_vec_pretty(&cfg).map_err(|_| "configuration error")?,
        )?;
        File::open(dir)
            .and_then(|f| f.sync_all())
            .map_err(|_| "cannot sync profile")?;
        Ok(cfg)
    }
    pub fn open(dir: &Path) -> Result<Self> {
        let meta = dir.symlink_metadata().map_err(|_| "profile unavailable")?;
        if !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
            return Err("agent profile must be a private directory");
        }
        let config: Config = load(&dir.join("agent.json"))?;
        config.check()?;
        let path = dir.join("signing.seed");
        let meta = path.symlink_metadata().map_err(|_| "missing signing key")?;
        if !meta.is_file() || meta.len() != 32 || meta.permissions().mode() & 0o077 != 0 {
            return Err("invalid private signing key");
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        File::open(path)
            .and_then(|mut f| f.read_exact(seed.as_mut()))
            .map_err(|_| "could not open signing key")?;
        if config.public_key != hex::encode(packet::public_key(seed.as_ref())?) {
            return Err("wrong profile key");
        }
        Ok(Self {
            dir: dir.to_owned(),
            config,
            seed,
        })
    }
    fn prefix(&self, owner: &str) -> String {
        format!("{}/{owner}", self.config.root)
    }
    fn pin(&self, owner: &str) -> Result<Vec<u8>> {
        let key = if owner == self.config.name {
            &self.config.public_key
        } else {
            &self
                .config
                .peers
                .get(owner)
                .ok_or("untrusted publisher")?
                .public_key
        };
        hex::decode(key).map_err(|_| "invalid pin")
    }

    fn application(&self, wire: &[u8], authenticated: Option<&str>) -> Result<Vec<u8>> {
        let from = authenticated.ok_or("authenticated caller required")?;
        let peer = self.config.peers.get(from).ok_or("unknown caller")?;
        let name = packet::exact_interest_name(wire).ok_or("expected exact name")?;
        if peer.ml_dsa_root.is_none()
            || name != generic_name(&format!("{}/echo", self.prefix(&self.config.name)))?
        {
            return Err("operation unavailable");
        }
        Ok(packet::sign_data(
            &name,
            &generic_name(&format!("{}/KEY/agent", self.prefix(&self.config.name)))?,
            b"review",
            self.seed.as_ref(),
            1,
        )?
        .to_vec())
    }
}
