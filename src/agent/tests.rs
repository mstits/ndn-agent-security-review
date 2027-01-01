//! Local tests use generated identities and a bounded Unix socket pair of endpoints.
use super::*;
use crate::unix;
use tokio::net::UnixListener;
use tokio::time::{Duration, timeout};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Result<Self> {
        let name = format!("ndn-{}", &hash(random()?.as_ref())[..16]);
        let dir = std::env::temp_dir().join(name);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|_| "cannot create scratch directory")?;
        Ok(Self(dir))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn two_pinned_calls_with_rotation_and_restart() -> Result<()> {
    let scratch = Scratch::new()?;
    let a = scratch.0.join("a");
    let b = scratch.0.join("b");
    let mut left = Agent::init(&a, "a", "/lab")?;
    let mut right = Agent::init(&b, "b", "/lab")?;
    let socket = scratch.0.join("s");
    let listener = UnixListener::bind(&socket).map_err(|_| "cannot bind temporary Unix socket")?;
    left.socket = Some(socket);
    let left_root = Agent::open(&a)?.auth_init(None)?.root_pin;
    let right_root = Agent::open(&b)?.auth_init(None)?.root_pin;
    left.peers.insert(
        "b".into(),
        Peer {
            public_key: right.public_key.clone(),
            ml_dsa_root: Some(right_root.clone()),
            ..Default::default()
        },
    );
    right.peers.insert(
        "a".into(),
        Peer {
            public_key: left.public_key.clone(),
            ml_dsa_root: Some(left_root.clone()),
            ..Default::default()
        },
    );
    fs::write(a.join("agent.json"), encode(&left)?).unwrap();
    fs::write(b.join("agent.json"), encode(&right)?).unwrap();
    let name = generic_name("/lab/b/echo")?;
    for round in 1..=2 {
        let caller = Agent::open(&a)?;
        let service = Agent::open(&b)?;
        if round == 2 {
            assert_eq!(caller.rotate_auth()?.root_pin, left_root);
            assert_eq!(service.rotate_auth()?.root_pin, right_root);
        }
        assert_eq!(caller.auth_status()?.unwrap().generation, round);
        assert_eq!(service.auth_status()?.unwrap().generation, round);
        let mut proofs = auth::Proofs::default();
        assert_eq!(
            service.respond(&packet::interest(&name, 1500)?, &mut proofs),
            Err("authenticated caller required")
        );
        let serve = async {
            for step in ["pq-cert", "pq-call", "pq-proof"] {
                let (mut conn, _) = listener
                    .accept()
                    .await
                    .map_err(|_| "missing fixture request")?;
                let (req, token) = unix::read_frame(&mut conn).await?;
                assert!(req.len() <= crate::MAX_BYTES);
                assert!(req.windows(step.len()).any(|v| v == step.as_bytes()));
                let response = service.respond(&req, &mut proofs)?;
                unix::reply(&mut conn, token, &response).await?;
            }
            Ok::<(), &'static str>(())
        };
        let exchange = async { tokio::try_join!(serve, caller.fetch_peer("b", &name)) };
        let (_, wire) = timeout(Duration::from_secs(25), exchange)
            .await
            .map_err(|_| "fixture timeout")??;
        let text = packet::verify_data(
            &wire,
            &name,
            &generic_name("/lab/b/KEY/agent")?,
            &caller.pin("b")?,
        )?;
        assert_eq!(text.as_ref(), b"review");
    }
    Ok(())
}

#[test]
fn separate_vault_and_transfer_contexts() -> Result<()> {
    let scratch = Scratch::new()?;
    let identity = protection::NewKey::prepare(false)?.store(&scratch.0)?;
    let wrapped = identity.wrap(protection::STATE, b"state")?;
    assert_eq!(
        identity.unwrap(protection::STATE, &wrapped)?.as_slice(),
        b"state"
    );
    assert!(identity.unwrap(protection::TRANSFER, &wrapped).is_err());
    let pk = identity.public().parse::<protection::Recipient>()?;
    let ciphertext = pk.encrypt(protection::TRANSFER, b"transfer")?;
    assert_eq!(
        identity
            .decrypt(protection::TRANSFER, &ciphertext)?
            .as_slice(),
        b"transfer"
    );
    assert!(identity.decrypt(protection::QUERY, &ciphertext).is_err());
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires both Secure Enclave ML-KEM-1024 and ML-DSA-87"]
fn cryptokit_hardware_enrollment_and_reopen() -> Result<()> {
    let scratch = Scratch::new()?;
    let dir = scratch.0.join("h");
    Agent::init_with_protection(&dir, "device", "/lab", true)?;
    let first = Agent::open(&dir)?.auth_init(None)?;
    assert_eq!(first.root_protection, "SecureEnclave.MLDSA87");
    let next = Agent::open(&dir)?.rotate_auth()?;
    assert_eq!(first.root_pin, next.root_pin);
    assert_ne!(first.key_id, next.key_id);
    assert_eq!(next.generation, 2);
    Ok(())
}
