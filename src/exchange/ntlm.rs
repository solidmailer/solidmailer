//! Connection-bound NTLMv2 over TLS, with mandatory MIC and channel binding.
//! Legacy primitives here are protocol key derivation only; TLS protects data
//! and the stored verifier comes only from a random application credential.
use anyhow::{Result, ensure};
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use rand::RngCore;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

const UNICODE: u32 = 1;
const REQUEST_TARGET: u32 = 4;
const SIGN: u32 = 0x10;
const SEAL: u32 = 0x20;
const NTLM: u32 = 0x200;
const ALWAYS_SIGN: u32 = 0x8000;
const TARGET_DOMAIN: u32 = 0x10000;
const EXTENDED: u32 = 0x80000;
const TARGET_INFO: u32 = 0x800000;
const VERSION: u32 = 0x2000000;
const KEY_128: u32 = 0x20000000;
const KEY_EXCH: u32 = 0x40000000;
const KEY_56: u32 = 0x80000000;
const REQUIRED: u32 = UNICODE | NTLM | EXTENDED | KEY_128;
const PROTECTED: u32 = REQUIRED | SIGN | SEAL | ALWAYS_SIGN | VERSION | KEY_EXCH | KEY_56;

fn bad() -> anyhow::Error {
    crate::core::CoreError::Unauthorized.into()
}
fn u16_at(bytes: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        bytes.get(offset..offset + 2).ok_or_else(bad)?.try_into()?,
    ))
}
fn u32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes.get(offset..offset + 4).ok_or_else(bad)?.try_into()?,
    ))
}
fn signature(bytes: &[u8], kind: u32) -> Result<()> {
    ensure!(
        bytes.len() <= 16 * 1024
            && bytes.get(..8) == Some(b"NTLMSSP\0")
            && u32_at(bytes, 8)? == kind,
        bad()
    );
    Ok(())
}
fn buffer(bytes: &[u8], field: usize, minimum: usize) -> Result<&[u8]> {
    let len = u16_at(bytes, field)? as usize;
    let capacity = u16_at(bytes, field + 2)? as usize;
    let offset = u32_at(bytes, field + 4)? as usize;
    ensure!(capacity >= len && (len == 0 || offset >= minimum), bad());
    bytes
        .get(offset..offset.checked_add(len).ok_or_else(bad)?)
        .ok_or_else(bad)
}
fn unicode(bytes: &[u8], maximum: usize) -> Result<String> {
    ensure!(bytes.len() <= maximum * 2 && bytes.len() % 2 == 0, bad());
    let value = String::from_utf16(
        &bytes
            .chunks_exact(2)
            .map(|part| u16::from_le_bytes([part[0], part[1]]))
            .collect::<Vec<_>>(),
    )
    .map_err(|_| bad())?;
    ensure!(!value.chars().any(char::is_control), bad());
    Ok(value)
}
fn utf16(value: &str) -> Vec<u8> {
    value.encode_utf16().flat_map(u16::to_le_bytes).collect()
}
fn field(output: &mut [u8], position: usize, len: usize, offset: usize) {
    output[position..position + 2].copy_from_slice(&(len as u16).to_le_bytes());
    output[position + 2..position + 4].copy_from_slice(&(len as u16).to_le_bytes());
    output[position + 4..position + 8].copy_from_slice(&(offset as u32).to_le_bytes());
}
fn av(output: &mut Vec<u8>, kind: u16, bytes: &[u8]) {
    output.extend_from_slice(&kind.to_le_bytes());
    output.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    output.extend_from_slice(bytes);
}
fn hash(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut mac = <Hmac<Md5> as Mac>::new_from_slice(key).expect("HMAC accepts keys of any length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}
pub(crate) fn channel_binding(endpoint: &[u8]) -> [u8; 16] {
    let mut binding = vec![0u8; 16];
    let application = [b"tls-server-end-point:".as_slice(), endpoint].concat();
    binding.extend_from_slice(&(application.len() as u32).to_le_bytes());
    binding.extend(application);
    Md5::digest(binding).into()
}
pub(super) struct Authenticate<'a> {
    pub username: String,
    pub domain: String,
    bytes: &'a [u8],
    nt: &'a [u8],
    session_key: &'a [u8],
    mic: usize,
    flags: u32,
}
impl<'a> Authenticate<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        signature(bytes, 3)?;
        let flags = u32_at(bytes, 60)?;
        ensure!(flags & REQUIRED == REQUIRED, bad());
        let mic = if flags & VERSION != 0 { 72 } else { 64 };
        ensure!(bytes.len() >= mic + 16, bad());
        let username = unicode(buffer(bytes, 36, mic + 16)?, 255)?;
        let domain = unicode(buffer(bytes, 28, mic + 16)?, 255)?;
        ensure!(!username.is_empty(), bad());
        unicode(buffer(bytes, 44, mic + 16)?, 255)?;
        let lm = buffer(bytes, 12, mic + 16)?;
        ensure!(lm.is_empty() || lm.len() == 24, bad());
        let nt = buffer(bytes, 20, mic + 16)?;
        ensure!(nt.len() >= 48 && nt.len() <= 8192, bad());
        let session_key = buffer(bytes, 52, mic + 16)?;
        ensure!(session_key.len() <= 16, bad());
        Ok(Self {
            username,
            domain,
            bytes,
            nt,
            session_key,
            mic,
            flags,
        })
    }
}
pub(super) struct Challenge {
    negotiate: Vec<u8>,
    pub message: Vec<u8>,
    nonce: [u8; 8],
    timestamp: u64,
    flags: u32,
    issued: Instant,
    binding: [u8; 16],
    spn: String,
    names: BTreeMap<u16, Vec<u8>>,
}
impl Challenge {
    pub fn new(negotiate: &[u8], hostname: &str, domain: &str, binding: [u8; 16]) -> Result<Self> {
        ensure!(binding != [0u8; 16], bad());
        signature(negotiate, 1)?;
        let offered = u32_at(negotiate, 12)?;
        ensure!(offered & REQUIRED == REQUIRED, bad());
        ensure!(hostname.len() <= 253 && domain.len() <= 253, bad());
        let minimum = if offered & VERSION != 0 { 40 } else { 32 };
        buffer(negotiate, 16, minimum)?;
        buffer(negotiate, 24, minimum)?;
        let mut flags = (offered & PROTECTED) | REQUEST_TARGET | TARGET_DOMAIN | TARGET_INFO;
        if flags & (SIGN | SEAL) == 0 {
            flags &= !KEY_EXCH;
        }
        let target = utf16(
            &domain
                .split('.')
                .next()
                .unwrap_or(domain)
                .to_ascii_uppercase(),
        );
        let names = BTreeMap::from([
            (
                1,
                utf16(
                    &hostname
                        .split('.')
                        .next()
                        .unwrap_or(hostname)
                        .to_ascii_uppercase(),
                ),
            ),
            (2, target.clone()),
            (3, utf16(hostname)),
            (4, utf16(domain)),
            (5, utf16(domain)),
        ]);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
        let timestamp =
            (now.as_secs() + 11_644_473_600) * 10_000_000 + u64::from(now.subsec_nanos() / 100);
        let mut info = Vec::new();
        for (kind, value) in &names {
            av(&mut info, *kind, value);
        }
        av(&mut info, 6, &2u32.to_le_bytes());
        av(&mut info, 7, &timestamp.to_le_bytes());
        let spn = format!("HTTP/{hostname}");
        av(&mut info, 9, &utf16(&spn));
        av(&mut info, 10, &[0u8; 16]);
        av(&mut info, 0, &[]);
        let header = if flags & VERSION != 0 { 56 } else { 48 };
        let mut message = vec![0u8; header];
        message[..8].copy_from_slice(b"NTLMSSP\0");
        message[8..12].copy_from_slice(&2u32.to_le_bytes());
        field(&mut message, 12, target.len(), header);
        message[20..24].copy_from_slice(&flags.to_le_bytes());
        let mut nonce = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        message[24..32].copy_from_slice(&nonce);
        field(&mut message, 40, info.len(), header + target.len());
        if flags & VERSION != 0 {
            message[48..56].copy_from_slice(&[10, 0, 0, 0, 0, 0, 0, 15]);
        }
        message.extend(target);
        message.extend(info);
        Ok(Self {
            negotiate: negotiate.to_vec(),
            message,
            nonce,
            timestamp,
            flags,
            issued: Instant::now(),
            binding,
            spn,
            names,
        })
    }
    fn check(&self, auth: &Authenticate<'_>) -> Result<()> {
        ensure!(
            self.issued.elapsed() <= Duration::from_secs(120)
                && auth.flags & PROTECTED == self.flags & PROTECTED,
            bad().context("NTLMv2 challenge expired or negotiation flags changed")
        );
        let blob = &auth.nt[16..];
        ensure!(
            blob.get(..8) == Some([1, 1, 0, 0, 0, 0, 0, 0].as_slice())
                && blob.get(24..28) == Some([0; 4].as_slice()),
            bad().context("NTLMv2 unsupported response structure")
        );
        ensure!(
            u64::from_le_bytes(blob.get(8..16).ok_or_else(bad)?.try_into()?) == self.timestamp,
            bad().context("NTLMv2 challenge timestamp differs")
        );
        let mut values = BTreeMap::new();
        let mut offset = 28;
        loop {
            let kind = u16_at(blob, offset)?;
            let len = u16_at(blob, offset + 2)? as usize;
            offset += 4;
            if kind == 0 {
                ensure!(
                    len == 0 && blob.get(offset..) == Some([0; 4].as_slice()),
                    bad().context("NTLMv2 invalid target-info terminator")
                );
                break;
            }
            ensure!(
                values.len() < 32 && len <= 1024,
                bad().context("NTLMv2 target-info bounds exceeded")
            );
            let bytes = blob
                .get(offset..offset.checked_add(len).ok_or_else(bad)?)
                .ok_or_else(bad)?;
            ensure!(
                values.insert(kind, bytes).is_none(),
                bad().context("NTLMv2 duplicate target-info field")
            );
            offset += len;
        }
        for (kind, expected) in &self.names {
            ensure!(
                values
                    .get(kind)
                    .is_some_and(|value| *value == expected.as_slice()),
                bad().context("NTLMv2 server target names differ")
            );
        }
        ensure!(
            values.get(&6).is_some_and(|value| value.len() == 4
                && u32::from_le_bytes((*value).try_into().unwrap()) & 2 != 0),
            bad().context("NTLMv2 message integrity was not negotiated")
        );
        ensure!(
            values
                .get(&7)
                .is_some_and(|value| *value == self.timestamp.to_le_bytes().as_slice()),
            bad().context("NTLMv2 target-info timestamp differs")
        );
        let target = unicode(values.get(&9).ok_or_else(bad)?, 512)?;
        ensure!(
            target.eq_ignore_ascii_case(&self.spn)
                || target.eq_ignore_ascii_case(&format!("{}:443", self.spn)),
            bad().context("NTLMv2 service principal differs")
        );
        let binding = values.get(&10).ok_or_else(bad)?;
        ensure!(
            binding.len() == 16 && bool::from(binding.ct_eq(&self.binding)),
            bad().context("NTLMv2 TLS channel binding differs")
        );
        Ok(())
    }
    // The owning connection removes this challenge before checking candidates.
    // Trying a bounded list of app credentials does not make it replayable.
    fn matches(&self, auth: &Authenticate<'_>, nt_hash: &[u8; 16]) -> bool {
        use rc4::{KeyInit as _, StreamCipher};
        let mut response_key = response_key(nt_hash, &auth.username, &auth.domain);
        let expected = hash(&response_key, &[&self.nonce, &auth.nt[16..]]);
        let proof = bool::from(expected.ct_eq(&auth.nt[..16]));
        let mut key = hash(&response_key, &[&auth.nt[..16]]);
        response_key.fill(0);
        if self.flags & KEY_EXCH != 0 {
            if auth.session_key.len() != 16 {
                return false;
            }
            let Ok(mut cipher) = rc4::Rc4::new_from_slice(&key) else {
                return false;
            };
            key.copy_from_slice(auth.session_key);
            cipher.apply_keystream(&mut key);
        } else if !auth.session_key.is_empty() {
            return false;
        }
        let mut message = auth.bytes.to_vec();
        let provided = message[auth.mic..auth.mic + 16].to_vec();
        message[auth.mic..auth.mic + 16].fill(0);
        let expected = hash(&key, &[&self.negotiate, &self.message, &message]);
        key.fill(0);
        proof && bool::from(expected.ct_eq(&provided))
    }
    pub fn verify<T: Copy>(
        &self,
        auth: &Authenticate<'_>,
        candidates: &[(T, [u8; 16])],
    ) -> Result<Option<T>> {
        ensure!(candidates.len() <= 100, bad());
        self.check(auth)?;
        let mut matched = None;
        let mut duplicate = false;
        for (id, secret) in candidates {
            if self.matches(auth, secret) {
                duplicate |= matched.is_some();
                matched = Some(*id);
            }
        }
        Ok(if duplicate { None } else { matched })
    }
}
fn response_key(nt_hash: &[u8; 16], username: &str, domain: &str) -> [u8; 16] {
    hash(
        nt_hash,
        &[&utf16(&format!("{}{domain}", username.to_uppercase()))],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn microsoft_ntlmv2_key_derivation_vector() {
        assert_eq!(
            hex::encode(response_key(
                &crate::credentials::nt_hash("Password"),
                "User",
                "Domain"
            )),
            "0c868a403bfd7a93a3001ef22ef02e3f"
        );
    }
    proptest::proptest! {
        #[test]
        fn malformed_ntlm_messages_never_panic(bytes in proptest::collection::vec(proptest::num::u8::ANY,0..20000)){
            let _=Authenticate::parse(&bytes);
            let _=Challenge::new(&bytes,"mail.example.test","example.test",[1u8;16]);
        }
        #[test]
        fn structured_ntlm_security_buffers_and_target_info_are_bounded(extra in proptest::collection::vec(proptest::num::u8::ANY,0..8192),position in 0usize..8192,value in proptest::num::u8::ANY){
            let mut negotiate=vec![0u8;40];negotiate[..8].copy_from_slice(b"NTLMSSP\0");negotiate[8..12].copy_from_slice(&1u32.to_le_bytes());negotiate[12..16].copy_from_slice(&(REQUIRED|VERSION).to_le_bytes());
            let challenge=Challenge::new(&negotiate,"mail.example.test","example.test",[1u8;16]).unwrap();
            let mut blob=vec![0u8;28];blob[..2].copy_from_slice(&[1,1]);blob[8..16].copy_from_slice(&challenge.timestamp.to_le_bytes());blob.extend(extra);blob.extend([0u8;8]);
            let mut authenticate=vec![0u8;88];authenticate[..8].copy_from_slice(b"NTLMSSP\0");authenticate[8..12].copy_from_slice(&3u32.to_le_bytes());authenticate[60..64].copy_from_slice(&challenge.flags.to_le_bytes());
            let user=utf16("User");field(&mut authenticate,36,user.len(),88);let domain=utf16("Domain");field(&mut authenticate,28,domain.len(),88+user.len());
            field(&mut authenticate,20,16+blob.len(),88+user.len()+domain.len());authenticate.extend(user);authenticate.extend(domain);authenticate.extend([0u8;16]);authenticate.extend(blob);
            let length=authenticate.len();authenticate[position%length]=value;
            if let Ok(parsed)=Authenticate::parse(&authenticate){let _=challenge.verify(&parsed,&[((),[7u8;16])]);}
        }
    }
}
