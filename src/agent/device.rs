use super::*;
#[cfg(target_os = "macos")]
pub(crate) fn vault(seal: bool, data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    use std::process::{Command, Stdio};
    let mut child = Command::new("/usr/bin/swift")
        .args(["-e", include_str!("Vault.swift")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Apple developer tools required")?;
    let mut pipe = child.stdin.take().ok_or("missing key pipe")?;
    let sent = pipe
        .write_all(&[if seal { 1 } else { 2 }])
        .and_then(|_| pipe.write_all(data));
    drop(pipe);
    let output = child
        .wait_with_output()
        .map_err(|_| "Secure Enclave unavailable")?;
    let bytes = Zeroizing::new(output.stdout);
    if sent.is_err() || !output.status.success() || bytes.is_empty() || bytes.len() > 8192 {
        return Err("Secure Enclave ML-KEM-1024 unavailable or key damaged");
    }
    Ok(bytes)
}
#[cfg(not(target_os = "macos"))]
pub(crate) fn vault(_: bool, _: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    Err("hardware vault requires a Mac with Secure Enclave ML-KEM-1024")
}
