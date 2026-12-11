//! Check discovery in a child process with its own home, PATH and Rex settings.
#![cfg(unix)]

use std::{env, fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

use rextap::{DiscoveryError, discover_endpoint};

fn install_cli(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn expect(command: &mut Command, value: &Path) {
    let result = command.env("REXTAP_TEST_EXPECT", value).output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
}

#[test]
fn local_discovery() {
    if let Some(expected) = env::var_os("REXTAP_TEST_EXPECT") {
        let endpoint = discover_endpoint();
        if expected == "cli-failed" {
            assert!(matches!(
                endpoint,
                Err(DiscoveryError::CommandFailed { .. })
            ));
        } else {
            assert_eq!(endpoint.unwrap(), Path::new(&expected));
        }
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let xdg = home.join("xdg");
    let mut probe = Command::new(env::current_exe().unwrap());
    probe
        .args(["--exact", "local_discovery"])
        .env_clear()
        .env("HOME", home)
        .env("PATH", home.join("bin"));

    #[cfg(target_os = "macos")]
    expect(
        &mut probe,
        &home.join("Library/Application Support/rex/server.sock"),
    );
    probe.env("XDG_RUNTIME_DIR", &xdg);
    #[cfg(target_os = "macos")]
    expect(&mut probe, &xdg.join("rex/server.sock"));
    fs::create_dir(&xdg).unwrap();
    fs::set_permissions(&xdg, fs::Permissions::from_mode(0o700)).unwrap();
    expect(&mut probe, &xdg.join("rex/server.sock"));
    probe.env("REX_RUNTIME_DIR", home.join("custom"));
    expect(&mut probe, &home.join("custom/server.sock"));

    let user_cli = home.join(".local/bin/rex");
    install_cli(
        &user_cli,
        r#"echo '{"listeners":[{"endpoint":"unix:///user.sock"}]}'"#,
    );
    expect(&mut probe, Path::new("/user.sock"));

    install_cli(
        &home.join("server-bin/rex"),
        r#"echo '{"listeners":[{"endpoint":"unix:///bin.sock"}]}'"#,
    );
    probe.env("REX_BIN_DIR", home.join("server-bin"));
    expect(&mut probe, Path::new("/bin.sock"));

    install_cli(&home.join("bin/rex"), "exit 1");
    expect(&mut probe, Path::new("cli-failed"));
    probe.env("REX_SERVER", "unix:///Application%20Support/custom.sock");
    expect(&mut probe, Path::new("/Application Support/custom.sock"));
}
