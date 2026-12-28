use std::process::Command;

fn run(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_authkeys-audit"))
        .args(args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run binary");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn fingerprints_match_ssh_keygen() {
    let (code, out) = run(&["tests/fixtures/good_authorized_keys"]);
    assert_eq!(code, 0, "{out}");
    // Values from `ssh-keygen -lf` for the fixture keys.
    assert!(out.contains("SHA256:HghSb7gxx1RjBpRsV4sxoVtwCkdtkQUm9lil4NJUdj8"));
    assert!(out.contains("SHA256:H2EBd2qJqvOsNNlWTcuJWlv8beYU5wIsBd6WS6LbZbY"));
    assert!(out.contains("ED25519 256"));
    assert!(out.contains("RSA 4096"));
    assert!(out.contains("2 key(s) in 1 file(s): 0 error(s), 0 warning(s)"));
}

#[test]
fn weak_file_reports_everything() {
    let (code, out) = run(&["tests/fixtures/authorized_keys"]);
    assert_eq!(code, 1);
    for c in [
        "rsa-small",
        "rsa-too-small",
        "expired",
        "dsa-key",
        "cert-authority",
        "unknown-option",
        "duplicate-key",
        "no-restrictions",
    ] {
        assert!(out.contains(c), "missing {c}:\n{out}");
    }
    assert!(out.contains("ECDSA 384"));
    assert!(out.contains("DSA 1024"));
}

#[test]
fn json_output() {
    let (_, out) = run(&["-f", "json", "tests/fixtures/authorized_keys"]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["keys"], 7);
    let keys = v["files"][0]["keys"].as_array().unwrap();
    assert_eq!(keys[0]["options"][0]["name"], "from");
    assert_eq!(keys[0]["options"][0]["value"], "192.0.2.0/24,2001:db8::/32");
    assert_eq!(keys[1]["bits"], 4096);
}

#[test]
fn thresholds_strict_quiet_ignore() {
    let (code, _) = run(&["--strict", "tests/fixtures/good_authorized_keys"]);
    assert_eq!(code, 0);
    let (code, _) = run(&[
        "--min-rsa-bits",
        "8192",
        "--strict",
        "tests/fixtures/good_authorized_keys",
    ]);
    assert_eq!(code, 1);
    let (_, out) = run(&["-q", "tests/fixtures/authorized_keys"]);
    assert!(!out.contains("info["));
    let (code, _) = run(&[
        "--ignore",
        "dsa-key",
        "--ignore",
        "rsa-too-small",
        "tests/fixtures/authorized_keys",
    ]);
    assert_eq!(code, 0);
    let (code, _) = run(&["--ignore", "nope", "tests/fixtures/authorized_keys"]);
    assert_eq!(code, 2);
    let (code, _) = run(&["--fail-rsa-bits", "4096", "tests/fixtures/authorized_keys"]);
    assert_eq!(code, 2);
}

#[test]
fn missing_file() {
    assert_eq!(run(&["tests/fixtures/none"]).0, 2);
}
