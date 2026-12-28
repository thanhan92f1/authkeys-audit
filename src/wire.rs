//! Decoding of the SSH public key wire format (RFC 4253 section 6.6,
//! RFC 5656, RFC 8709, OpenSSH PROTOCOL.certkeys and PROTOCOL.u2f).

use serde::Serialize;

/// Facts extracted from a public key blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyInfo {
    /// Key type named inside the blob.
    pub key_type: String,
    /// Underlying algorithm family: rsa, dsa, ecdsa, ed25519, ed448.
    pub algorithm: &'static str,
    /// Key size in bits (modulus size for RSA/DSA, curve size otherwise).
    pub bits: u32,
    /// Hardware security key (FIDO, `sk-` types).
    pub security_key: bool,
    /// OpenSSH certificate (`*-cert-v01@openssh.com`).
    pub certificate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    Truncated,
    UnknownType(String),
    BadCurve(String),
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WireError::Truncated => f.write_str("key blob is truncated"),
            WireError::UnknownType(t) => write!(f, "unknown key type {t:?} inside the blob"),
            WireError::BadCurve(c) => write!(f, "unexpected ECDSA curve {c:?}"),
        }
    }
}

struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn string(&mut self) -> Result<&'a [u8], WireError> {
        if self.buf.len() < 4 {
            return Err(WireError::Truncated);
        }
        let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
        let rest = &self.buf[4..];
        if rest.len() < len {
            return Err(WireError::Truncated);
        }
        let (s, rest) = rest.split_at(len);
        self.buf = rest;
        Ok(s)
    }

    fn utf8(&mut self) -> Result<String, WireError> {
        Ok(String::from_utf8_lossy(self.string()?).into_owned())
    }

    /// Bit length of an mpint (big-endian two's complement, positive here).
    fn mpint_bits(&mut self) -> Result<u32, WireError> {
        let raw = self.string()?;
        let first = raw.iter().position(|b| *b != 0);
        Ok(match first {
            None => 0,
            Some(i) => (raw.len() - i - 1) as u32 * 8 + (8 - raw[i].leading_zeros()),
        })
    }
}

fn curve_bits(curve: &str) -> Result<u32, WireError> {
    match curve {
        "nistp256" => Ok(256),
        "nistp384" => Ok(384),
        "nistp521" => Ok(521),
        other => Err(WireError::BadCurve(other.to_string())),
    }
}

/// Decode a public key blob.
pub fn decode(blob: &[u8]) -> Result<KeyInfo, WireError> {
    let mut r = Reader { buf: blob };
    let key_type = r.utf8()?;
    let certificate = key_type.ends_with("-cert-v01@openssh.com");
    let base = key_type
        .strip_suffix("-cert-v01@openssh.com")
        .unwrap_or(&key_type)
        .to_string();
    if certificate {
        r.string()?; // nonce
    }
    let (algorithm, bits, security_key) = match base.as_str() {
        "ssh-rsa" => {
            let _e = r.mpint_bits()?;
            ("rsa", r.mpint_bits()?, false)
        }
        "ssh-dss" => {
            let p = r.mpint_bits()?;
            r.string()?; // q
            r.string()?; // g
            r.string()?; // y
            ("dsa", p, false)
        }
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => {
            if r.string()?.len() != 32 {
                return Err(WireError::Truncated);
            }
            let sk = base.starts_with("sk-");
            if sk {
                r.string()?; // application
            }
            ("ed25519", 256, sk)
        }
        "ssh-ed448" => {
            r.string()?;
            ("ed448", 456, false)
        }
        t if t.starts_with("ecdsa-sha2-") || t == "sk-ecdsa-sha2-nistp256@openssh.com" => {
            let curve = r.utf8()?;
            let bits = curve_bits(&curve)?;
            if !t.ends_with(&curve) && !t.contains(&format!("{curve}@")) {
                return Err(WireError::BadCurve(curve));
            }
            r.string()?; // Q
            let sk = t.starts_with("sk-");
            if sk {
                r.string()?; // application
            }
            ("ecdsa", bits, sk)
        }
        _ => return Err(WireError::UnknownType(key_type)),
    };
    Ok(KeyInfo {
        key_type,
        algorithm,
        bits,
        security_key,
        certificate,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn put_string(out: &mut Vec<u8>, s: &[u8]) {
        out.extend_from_slice(&(s.len() as u32).to_be_bytes());
        out.extend_from_slice(s);
    }

    /// Build an RSA blob with a modulus of exactly `bits` bits.
    pub fn rsa_blob(bits: usize, seed: u8) -> Vec<u8> {
        let mut n = vec![seed | 1; bits / 8];
        n[0] = 0x80 | seed;
        let mut mp = vec![0u8];
        mp.extend_from_slice(&n);
        let mut out = Vec::new();
        put_string(&mut out, b"ssh-rsa");
        put_string(&mut out, &[1, 0, 1]);
        put_string(&mut out, &mp);
        out
    }

    pub fn ed25519_blob(seed: u8) -> Vec<u8> {
        let mut out = Vec::new();
        put_string(&mut out, b"ssh-ed25519");
        put_string(&mut out, &[seed; 32]);
        out
    }

    #[test]
    fn rsa_bits() {
        for bits in [1024, 2048, 3072, 4096] {
            let k = decode(&rsa_blob(bits, 3)).unwrap();
            assert_eq!((k.algorithm, k.bits), ("rsa", bits as u32));
        }
    }

    #[test]
    fn ed25519_and_sk() {
        assert_eq!(decode(&ed25519_blob(7)).unwrap().bits, 256);
        let mut b = Vec::new();
        put_string(&mut b, b"sk-ssh-ed25519@openssh.com");
        put_string(&mut b, &[1; 32]);
        put_string(&mut b, b"ssh:");
        let k = decode(&b).unwrap();
        assert!(k.security_key);
        assert_eq!(k.algorithm, "ed25519");
    }

    #[test]
    fn ecdsa_curves() {
        for (t, c, bits) in [
            ("ecdsa-sha2-nistp256", "nistp256", 256),
            ("ecdsa-sha2-nistp521", "nistp521", 521),
        ] {
            let mut b = Vec::new();
            put_string(&mut b, t.as_bytes());
            put_string(&mut b, c.as_bytes());
            put_string(&mut b, &[4; 65]);
            assert_eq!(decode(&b).unwrap().bits, bits);
        }
        let mut b = Vec::new();
        put_string(&mut b, b"ecdsa-sha2-nistp256");
        put_string(&mut b, b"nistp384");
        put_string(&mut b, &[4; 97]);
        assert!(matches!(decode(&b), Err(WireError::BadCurve(_))));
    }

    #[test]
    fn dsa_and_cert() {
        let mut b = Vec::new();
        put_string(&mut b, b"ssh-dss");
        put_string(&mut b, &[0x80; 128]);
        for _ in 0..3 {
            put_string(&mut b, &[1; 20]);
        }
        assert_eq!(decode(&b).unwrap().bits, 1024);

        let mut c = Vec::new();
        put_string(&mut c, b"ssh-ed25519-cert-v01@openssh.com");
        put_string(&mut c, &[9; 32]);
        put_string(&mut c, &[2; 32]);
        let k = decode(&c).unwrap();
        assert!(k.certificate);
        assert_eq!(k.algorithm, "ed25519");
    }

    #[test]
    fn errors() {
        assert_eq!(decode(&[0, 0, 0]), Err(WireError::Truncated));
        assert_eq!(decode(&[0, 0, 0, 9, b'x']), Err(WireError::Truncated));
        let mut b = Vec::new();
        put_string(&mut b, b"ssh-foo");
        assert!(matches!(decode(&b), Err(WireError::UnknownType(_))));
        let mut short = Vec::new();
        put_string(&mut short, b"ssh-ed25519");
        put_string(&mut short, &[1; 16]);
        assert_eq!(decode(&short), Err(WireError::Truncated));
    }
}
