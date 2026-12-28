use authkeys_audit::{audit, KeyEntry, Options, Report, Severity, CODES};
use clap::{Parser, ValueEnum};
use serde::Serialize;
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum Format {
    Text,
    Json,
}

/// Audit OpenSSH authorized_keys files: key types and sizes, SHA256
/// fingerprints, duplicate keys, unknown options and expired keys.
///
/// Exit status: 0 no errors, 1 errors found (or warnings with --strict),
/// 2 usage or I/O error.
#[derive(Parser, Debug)]
#[command(version, about)]
struct Cli {
    /// authorized_keys files ("-" reads standard input). Defaults to ~/.ssh/authorized_keys
    files: Vec<PathBuf>,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = Format::Text)]
    format: Format,

    /// RSA keys smaller than this are warnings
    #[arg(long, default_value_t = 3072, value_name = "BITS")]
    min_rsa_bits: u32,

    /// RSA keys smaller than this are errors
    #[arg(long, default_value_t = 2048, value_name = "BITS")]
    fail_rsa_bits: u32,

    /// Treat warnings as errors for the exit status
    #[arg(long)]
    strict: bool,

    /// Hide info-level findings
    #[arg(short, long)]
    quiet: bool,

    /// Do not report this finding code (repeatable)
    #[arg(long, value_name = "CODE")]
    ignore: Vec<String>,

    /// Print all finding codes and exit
    #[arg(long)]
    list_codes: bool,
}

#[derive(Serialize)]
struct FileOut<'a> {
    path: String,
    keys: &'a [KeyEntry],
}

fn default_file() -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .unwrap_or_default();
    PathBuf::from(home).join(".ssh").join("authorized_keys")
}

fn read(path: &PathBuf) -> std::io::Result<String> {
    if path.as_os_str() == "-" {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        Ok(s)
    } else {
        Ok(String::from_utf8_lossy(&std::fs::read(path)?).into_owned())
    }
}

fn describe(k: &KeyEntry) -> String {
    let kind = match (&k.algorithm, k.bits) {
        (Some(a), Some(b)) => {
            let mut s = format!("{} {b}", a.to_uppercase());
            if k.security_key {
                s.push_str(" (security key)");
            }
            if k.certificate {
                s.push_str(" (certificate)");
            }
            s
        }
        _ => k.key_type.clone().unwrap_or_else(|| "?".into()),
    };
    let opts: Vec<&str> = k.options.iter().map(|o| o.name.as_str()).collect();
    format!(
        "{kind:<12} {:<51} {}{}",
        k.fingerprint.as_deref().unwrap_or("-"),
        k.comment.as_deref().unwrap_or("(no comment)"),
        if opts.is_empty() {
            String::new()
        } else {
            format!("  [{}]", opts.join(","))
        }
    )
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.list_codes {
        for (code, sev, desc) in CODES {
            println!("{code:<18} {sev:<8} {desc}");
        }
        return ExitCode::SUCCESS;
    }
    for code in &cli.ignore {
        if !CODES.iter().any(|(c, _, _)| c == code) {
            eprintln!("authkeys-audit: unknown finding code {code:?} (see --list-codes)");
            return ExitCode::from(2);
        }
    }
    if cli.fail_rsa_bits > cli.min_rsa_bits {
        eprintln!("authkeys-audit: --fail-rsa-bits must not exceed --min-rsa-bits");
        return ExitCode::from(2);
    }
    let opts = Options {
        min_rsa_bits: cli.min_rsa_bits,
        fail_rsa_bits: cli.fail_rsa_bits,
        ..Options::default()
    };
    let files = if cli.files.is_empty() {
        vec![default_file()]
    } else {
        cli.files.clone()
    };

    let mut reports: Vec<(String, Report)> = Vec::new();
    for path in &files {
        match read(path) {
            Ok(text) => {
                let mut r = audit(&text, &opts);
                for k in &mut r.keys {
                    k.findings.retain(|f| {
                        !cli.ignore.iter().any(|c| c == f.code)
                            && !(cli.quiet && f.severity == Severity::Info)
                    });
                }
                reports.push((path.display().to_string(), r));
            }
            Err(e) => {
                eprintln!("authkeys-audit: {}: {e}", path.display());
                return ExitCode::from(2);
            }
        }
    }

    let errors: usize = reports.iter().map(|(_, r)| r.count(Severity::Error)).sum();
    let warnings: usize = reports
        .iter()
        .map(|(_, r)| r.count(Severity::Warning))
        .sum();
    let keys: usize = reports.iter().map(|(_, r)| r.keys.len()).sum();

    match cli.format {
        Format::Json => {
            let out: Vec<FileOut> = reports
                .iter()
                .map(|(p, r)| FileOut {
                    path: p.clone(),
                    keys: &r.keys,
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "files": out,
                    "keys": keys,
                    "errors": errors,
                    "warnings": warnings,
                }))
                .expect("serializable")
            );
        }
        Format::Text => {
            for (path, r) in &reports {
                for k in &r.keys {
                    println!("{path}:{}: {}", k.line, describe(k));
                    for f in &k.findings {
                        println!("    {}[{}]: {}", f.severity, f.code, f.message);
                    }
                }
            }
            println!(
                "{keys} key(s) in {} file(s): {errors} error(s), {warnings} warning(s)",
                reports.len()
            );
        }
    }

    if errors > 0 || (cli.strict && warnings > 0) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
