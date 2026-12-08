//! Release signing tool (docs/specs/pq-crypto.md section 6). Composite Ed25519+ML-DSA-65
//! signatures come from `lomi-remote-crypto`; this file only builds the signed message
//! and handles files and keys.
//!
//!   lomi-pq-sign keygen --out-dir DIR
//!   lomi-pq-sign sign   --kind host-manifest|desktop-artifact --key-env ENV FILE
//!   lomi-pq-sign verify --kind KIND --public-key HEX|FILE FILE
use lomi_remote_crypto::sig::{self, SigningKey, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const KINDS: [&str; 2] = ["host-manifest", "desktop-artifact"];
const MAX_FILE: u64 = 2 * 1024 * 1024 * 1024;

type R<T> = Result<T, String>;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> R<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2)
        || !s
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err("expected lowercase hex".into());
    }
    Ok((0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect())
}

/// CBOR ["lomi-release", kind, SHA-256(file)] exactly as in spec section 6.
pub fn message(kind: &str, digest: &[u8; 32]) -> R<Vec<u8>> {
    if !KINDS.contains(&kind) {
        return Err(format!("kind must be one of {KINDS:?}"));
    }
    let mut e = minicbor::Encoder::new(Vec::new());
    e.array(3)
        .unwrap()
        .str("lomi-release")
        .unwrap()
        .str(kind)
        .unwrap()
        .bytes(digest)
        .unwrap();
    Ok(e.into_writer())
}

fn file_message(kind: &str, file: &Path) -> R<Vec<u8>> {
    let meta = fs::symlink_metadata(file).map_err(|e| format!("{}: {e}", file.display()))?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return Err("input must be a regular file of bounded size".into());
    }
    let data = fs::read(file).map_err(|e| e.to_string())?;
    message(kind, &Sha256::digest(&data).into())
}

fn signing_key(secret_hex: &str) -> R<SigningKey> {
    let raw = Zeroizing::new(unhex(secret_hex)?);
    if raw.len() != 64 {
        return Err("secret key must be 64 bytes (128 hex characters)".into());
    }
    Ok(SigningKey::from_seeds(
        raw[..32].try_into().unwrap(),
        raw[32..].try_into().unwrap(),
    ))
}

pub fn sign_file(kind: &str, secret_hex: &str, file: &Path) -> R<PathBuf> {
    let key = signing_key(secret_hex)?;
    let msg = file_message(kind, file)?;
    let signature = key.sign(&msg);
    sig::verify(&key.public_key().to_bytes(), &msg, &signature).map_err(|_| "self-check failed")?;
    let mut out = file.as_os_str().to_owned();
    out.push(".pqsig");
    let out = PathBuf::from(out);
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&out)
        .and_then(|mut f| f.write_all(&signature))
        .map_err(|e| format!("{}: {e}", out.display()))?;
    Ok(out)
}

pub fn verify_file(kind: &str, public: &str, file: &Path) -> R<()> {
    let pk = if public.len() == PUBLIC_KEY_LEN * 2 {
        unhex(public)?
    } else {
        unhex(&fs::read_to_string(public).map_err(|e| format!("public key: {e}"))?)?
    };
    let mut sp = file.as_os_str().to_owned();
    sp.push(".pqsig");
    let signature = fs::read(&sp).map_err(|e| format!("signature: {e}"))?;
    if signature.len() != SIGNATURE_LEN {
        return Err("signature has the wrong length".into());
    }
    sig::verify(&pk, &file_message(kind, file)?, &signature)
        .map_err(|_| "signature is invalid".into())
}

fn inside_git_repo(dir: &Path) -> bool {
    let mut p = Some(dir);
    while let Some(d) = p {
        if d.join(".git").exists() {
            return true;
        }
        p = d.parent();
    }
    false
}

pub fn keygen(out_dir: &Path) -> R<(PathBuf, PathBuf)> {
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let dir = out_dir.canonicalize().map_err(|e| e.to_string())?;
    if inside_git_repo(&dir) {
        return Err("refusing to write keys inside a git repository".into());
    }
    let mut seeds = Zeroizing::new([0u8; 64]);
    getrandom::fill(&mut seeds[..]).map_err(|_| "entropy unavailable")?;
    let key = signing_key(&hex(&seeds[..]))?;
    let (sp, pp) = (
        dir.join("release-key.secret.hex"),
        dir.join("release-key.public.hex"),
    );
    let write = |p: &Path, s: &str, mode: u32| -> R<()> {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(p)
            .and_then(|mut f| f.write_all(s.as_bytes()))
            .map_err(|e| format!("{}: {e}", p.display()))
    };
    write(&sp, &format!("{}\n", hex(&seeds[..])), 0o600)?;
    write(
        &pp,
        &format!("{}\n", hex(&key.public_key().to_bytes())),
        0o644,
    )?;
    Ok((sp, pp))
}

fn opt(args: &[String], name: &str) -> R<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
        .ok_or_else(|| format!("missing {name}"))
}

fn run(args: &[String]) -> R<()> {
    let file = || {
        args.last()
            .map(PathBuf::from)
            .ok_or_else(|| "missing file".to_string())
    };
    match args.first().map(String::as_str) {
        Some("keygen") => {
            let (s, p) = keygen(Path::new(&opt(args, "--out-dir")?))?;
            println!("secret: {}\npublic: {}", s.display(), p.display());
        }
        Some("sign") => {
            let env = opt(args, "--key-env")?;
            let secret =
                Zeroizing::new(std::env::var(&env).map_err(|_| format!("{env} is not set"))?);
            println!(
                "{}",
                sign_file(&opt(args, "--kind")?, &secret, &file()?)?.display()
            );
        }
        Some("verify") => {
            verify_file(&opt(args, "--kind")?, &opt(args, "--public-key")?, &file()?)?;
            println!("ok");
        }
        _ => return Err("usage: lomi-pq-sign keygen|sign|verify (see source header)".into()),
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&args) {
        eprintln!("lomi-pq-sign: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (tempfile::TempDir, String, String, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let (s, p) = keygen(&t.path().join("k")).unwrap();
        let f = t.path().join("m.json");
        fs::write(&f, b"{\"product\":\"lomiremote\"}").unwrap();
        (
            t,
            fs::read_to_string(s).unwrap(),
            fs::read_to_string(p).unwrap().trim().into(),
            f,
        )
    }

    #[test]
    fn round_trip_and_wrong_kind() {
        let (_t, secret, public, f) = setup();
        let out = sign_file("host-manifest", &secret, &f).unwrap();
        assert_eq!(fs::read(out).unwrap().len(), 3373);
        verify_file("host-manifest", &public, &f).unwrap();
        assert!(verify_file("desktop-artifact", &public, &f).is_err());
        assert!(sign_file("other", &secret, &f).is_err());
    }

    #[test]
    fn flipped_byte_rejected() {
        let (_t, secret, public, f) = setup();
        let sp = sign_file("desktop-artifact", &secret, &f).unwrap();
        let good = fs::read(&sp).unwrap();
        for i in [0, 63, 64, 3372] {
            let mut bad = good.clone();
            bad[i] ^= 1;
            fs::write(&sp, bad).unwrap();
            assert!(
                verify_file("desktop-artifact", &public, &f).is_err(),
                "byte {i}"
            );
        }
        fs::write(&sp, &good).unwrap();
        fs::write(&f, b"tampered").unwrap();
        assert!(verify_file("desktop-artifact", &public, &f).is_err());
    }

    #[test]
    fn matches_spec_message_bytes() {
        let (_t, secret, public, f) = setup();
        let digest: [u8; 32] = Sha256::digest(fs::read(&f).unwrap()).into();
        let mut m = vec![0x83, 0x6c];
        m.extend(b"lomi-release");
        m.extend([0x70]);
        m.extend(b"desktop-artifact");
        m.extend([0x58, 0x20]);
        m.extend(digest);
        assert_eq!(message("desktop-artifact", &digest).unwrap(), m);
        let sp = sign_file("desktop-artifact", &secret, &f).unwrap();
        sig::verify(&unhex(&public).unwrap(), &m, &fs::read(sp).unwrap()).unwrap();
        let mut h = vec![0x83, 0x6c];
        h.extend(b"lomi-release");
        h.push(0x6d);
        h.extend(b"host-manifest");
        h.extend([0x58, 0x20]);
        h.extend(digest);
        assert_eq!(message("host-manifest", &digest).unwrap(), h);
    }

    #[test]
    fn keygen_refuses_repo_and_overwrite() {
        let t = tempfile::tempdir().unwrap();
        fs::create_dir(t.path().join(".git")).unwrap();
        assert!(keygen(&t.path().join("k")).is_err());
        let (_t2, ..) = setup();
        let d = tempfile::tempdir().unwrap();
        keygen(d.path()).unwrap();
        assert!(keygen(d.path()).is_err());
    }
}
