//! Contract between `deploy/appliance/install-appliance.sh` and the `lantern` CLI: the installer
//! probes an existing vault with `--export-peer-invite` before it changes anything.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn run(vault: &Path, channel: &str, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lantern"))
        .arg("--vault")
        .arg(vault)
        .args(["--channel", channel, "--export-peer-invite"])
        .args(extra)
        .output()
        .unwrap()
}

fn dir_contents(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .map(|p| (p.clone(), fs::read(&p).unwrap()))
        .collect()
}

#[test]
fn installer_vault_probe_rejects_another_hall_and_never_writes() {
    let dir = std::env::temp_dir().join(format!("lantern-installer-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let vault = dir.join("lantern.enc");
    let init = run(&vault, "pine-ridge", &["--init"]);
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let before = dir_contents(&dir);

    assert!(run(&vault, "pine-ridge", &[]).status.success());

    let wrong = run(&vault, "oak-school", &[]);
    let err = String::from_utf8_lossy(&wrong.stderr);
    assert!(!wrong.status.success());
    assert!(
        err.contains("'oak-school' not found in vault, which has 'pine-ridge'"),
        "{err}"
    );

    assert_eq!(dir_contents(&dir), before, "the probe must be read-only");
    let _ = fs::remove_dir_all(&dir);
}
