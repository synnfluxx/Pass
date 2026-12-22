use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::models::TotpCode;

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone)]
pub struct TotpConfig {
    pub secret: Zeroizing<Vec<u8>>,
    pub digits: u32,
    pub period: u32,
    pub algorithm: TotpAlgorithm,
}

impl fmt::Debug for TotpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpConfig")
            .field("secret", &"[REDACTED]")
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

pub fn parse_totp_input(input: &str) -> Result<TotpConfig, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Empty TOTP secret".into());
    }

    // Support both standard `otpauth://` and Apple Passwords `apple-otpauth://` URIs.
    let uri_rest = if trimmed.len() >= 10 && trimmed[..10].eq_ignore_ascii_case("otpauth://") {
        Some(&trimmed[10..])
    } else if trimmed.len() >= 16 && trimmed[..16].eq_ignore_ascii_case("apple-otpauth://") {
        Some(&trimmed[16..])
    } else {
        None
    };

    if let Some(rest) = uri_rest {
        // Apple Passwords may emit `otpauth://totp/?secret=...`, `otpauth://totp/Label?secret=...`,
        // or `otpauth://totp?secret=...` (without a slash before `?`).
        let is_totp = rest.len() >= 4
            && rest[..4].eq_ignore_ascii_case("totp")
            && matches!(rest.as_bytes().get(4), Some(b'/') | Some(b'?'));
        if !is_totp {
            return Err("Only otpauth://totp/ URIs are supported".into());
        }

        let without_fragment = trimmed.split('#').next().unwrap_or(trimmed);
        let query = without_fragment
            .split_once('?')
            .map(|(_, q)| q)
            .ok_or_else(|| "Invalid otpauth URI: missing query".to_string())?;

        let mut secret_b32: Option<Zeroizing<String>> = None;
        let mut digits: u32 = 6;
        let mut period: u32 = 30;
        let mut algorithm = TotpAlgorithm::Sha1;

        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            if let Some((raw_k, raw_v)) = pair.split_once('=') {
                let k = raw_k.trim().to_ascii_lowercase();
                let v = Zeroizing::new(percent_decode(raw_v)?);
                let v_trim = v.trim();
                match k.as_str() {
                    "secret" => {
                        if !v_trim.is_empty() {
                            secret_b32 = Some(Zeroizing::new(v_trim.to_string()));
                        }
                    }
                    "digits" if !v_trim.is_empty() => {
                        let d = v_trim
                            .parse::<u32>()
                            .map_err(|_| "Invalid TOTP digits parameter".to_string())?;
                        if !(6..=8).contains(&d) {
                            return Err("TOTP digits must be 6, 7, or 8".into());
                        }
                        digits = d;
                    }
                    "period" if !v_trim.is_empty() => {
                        let p = v_trim
                            .parse::<u32>()
                            .map_err(|_| "Invalid TOTP period parameter".to_string())?;
                        if !(15..=120).contains(&p) {
                            return Err("TOTP period must be between 15 and 120 seconds".into());
                        }
                        period = p;
                    }
                    "algorithm" if !v_trim.is_empty() => {
                        algorithm = match v_trim.to_ascii_uppercase().as_str() {
                            "SHA1" | "SHA-1" => TotpAlgorithm::Sha1,
                            "SHA256" | "SHA-256" => TotpAlgorithm::Sha256,
                            "SHA512" | "SHA-512" => TotpAlgorithm::Sha512,
                            _ => return Err("Unsupported TOTP algorithm".into()),
                        };
                    }
                    _ => {}
                }
            }
        }

        let secret_str =
            secret_b32.ok_or_else(|| "Missing secret parameter in otpauth URI".to_string())?;
        let secret = decode_base32(&secret_str)?;
        return Ok(TotpConfig {
            secret: Zeroizing::new(secret),
            digits,
            period,
            algorithm,
        });
    }

    let secret = decode_base32(trimmed)?;
    Ok(TotpConfig {
        secret: Zeroizing::new(secret),
        digits: 6,
        period: 30,
        algorithm: TotpAlgorithm::Sha1,
    })
}

pub fn generate_totp_now(input: &str) -> Result<TotpCode, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    generate_totp_at(input, now)
}

pub fn generate_totp_at(input: &str, unix_seconds: u64) -> Result<TotpCode, String> {
    let cfg = parse_totp_input(input)?;
    let period = cfg.period as u64;
    let counter = unix_seconds / period;
    let remaining = (period - (unix_seconds % period)) as u32;
    let counter_bytes = counter.to_be_bytes();

    let digest: Zeroizing<Vec<u8>> = match cfg.algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac = HmacSha1::new_from_slice(&cfg.secret).map_err(|_| "HMAC init failed")?;
            mac.update(&counter_bytes);
            Zeroizing::new(mac.finalize().into_bytes().to_vec())
        }
        TotpAlgorithm::Sha256 => {
            let mut mac =
                HmacSha256::new_from_slice(&cfg.secret).map_err(|_| "HMAC init failed")?;
            mac.update(&counter_bytes);
            Zeroizing::new(mac.finalize().into_bytes().to_vec())
        }
        TotpAlgorithm::Sha512 => {
            let mut mac =
                HmacSha512::new_from_slice(&cfg.secret).map_err(|_| "HMAC init failed")?;
            mac.update(&counter_bytes);
            Zeroizing::new(mac.finalize().into_bytes().to_vec())
        }
    };

    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let bin_code = (((digest[offset] & 0x7f) as u32) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);

    let modulo = 10u32.pow(cfg.digits);
    let otp = bin_code % modulo;
    let code = format!("{:0width$}", otp, width = cfg.digits as usize);

    Ok(TotpCode {
        code,
        remaining_seconds: remaining,
        period: cfg.period,
    })
}

fn percent_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("Truncated percent-encoding in otpauth URI".into());
            }
            let hi = hex_val(bytes[i + 1]).ok_or("Invalid percent-encoding hex")?;
            let lo = hex_val(bytes[i + 2]).ok_or("Invalid percent-encoding hex")?;
            out.push((hi << 4) | lo);
            i += 3;
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out.to_vec()).map_err(|_| "Invalid UTF-8 in otpauth URI".to_string())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_base32(input: &str) -> Result<Vec<u8>, String> {
    let mut cleaned = Zeroizing::new(Vec::with_capacity(input.len()));
    let mut saw_pad = false;
    for ch in input.chars() {
        if ch.is_whitespace() || ch == '-' {
            continue;
        }
        if ch == '=' {
            saw_pad = true;
            continue;
        }
        if saw_pad {
            return Err("Invalid padding position in Base32 secret".into());
        }
        let val: u8 = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u8) - b'A',
            '2'..='7' => (ch as u8) - b'2' + 26,
            _ => return Err("Invalid Base32 character".into()),
        };
        cleaned.push(val);
    }

    if cleaned.is_empty() {
        return Err("Empty Base32 secret".into());
    }

    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    let mut out = Vec::with_capacity((cleaned.len() * 5) / 8);

    for &val in cleaned.iter() {
        buffer = (buffer << 5) | (val as u32);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xFF) as u8);
        }
    }
    buffer.zeroize();
    if out.is_empty() {
        return Err("Base32 secret is too short".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_sha256_sha512_and_uri_parsing() {
        // RFC 6238 SHA-1 vector ("12345678901234567890")
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let t59 = generate_totp_at(secret, 59).unwrap();
        assert_eq!(t59.code, "287082");
        assert_eq!(t59.remaining_seconds, 1);
        assert_eq!(generate_totp_at(secret, 1111111109).unwrap().code, "081804");

        // RFC 6238 SHA-256 vector (32 bytes, 8 digits, t=59 -> 46119246)
        let sha256_uri = "otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA%3D%3D&algorithm=SHA256&digits=8&period=30";
        assert_eq!(generate_totp_at(sha256_uri, 59).unwrap().code, "46119246");

        // RFC 6238 SHA-512 vector (64 bytes "1234567890" x6 + "1234", 8 digits, t=59 -> 90693936)
        let sha512_b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA=";
        let sha512_uri =
            format!("otpauth://totp/Test?secret={sha512_b32}&algorithm=SHA512&digits=8&period=30");
        assert_eq!(generate_totp_at(&sha512_uri, 59).unwrap().code, "90693936");

        // Apple Passwords variants: no slash before `?`, `apple-otpauth://`, `+` spaces, empty params
        let apple_no_slash = "otpauth://totp?secret=GEZD+GNBV+GY3T+QOJQ+GEZD+GNBV+GY3T+QOJQ&algorithm=&digits=&period=";
        assert_eq!(generate_totp_at(apple_no_slash, 59).unwrap().code, "287082");

        let apple_scheme = "apple-otpauth://totp/accounts.google.com:mxwqzz?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Google";
        assert_eq!(generate_totp_at(apple_scheme, 59).unwrap().code, "287082");

        // Reject HOTP URI and invalid Base32
        assert!(generate_totp_at("otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP", 59).is_err());
        assert!(generate_totp_at("JBS=WY3DP", 59).is_err());
    }
}
