//! OOXML（`.xlsx` / `.docx` / `.pptx`）ECMA-376 Agile Encryption 原生加解密模块（`rust/src/ooxml.rs`）。
//!
//! 实现标准：MS-OFFCRYPTO §2.3.4.10（Office 2010+ Agile Encryption，兼容 Excel / Word / PowerPoint / WPS / LibreOffice）。
//!
//! 待添加到 `rust/Cargo.toml` 的纯 Rust 依赖（无 C 依赖，兼容 UOS glibc 2.17）：
//! ```toml
//! base64 = "0.22"
//! cbc = "0.1"
//! cfb = "0.10"
//! ```

use std::io::{Cursor, Read, Write};
use std::path::Path;

use aes::cipher::{block_padding::NoPadding, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use aes::Aes256;
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use cbc::{Decryptor, Encryptor};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

type Aes256CbcEnc = Encryptor<Aes256>;
type Aes256CbcDec = Decryptor<Aes256>;
type HmacSha512 = Hmac<Sha512>;

const VERSION_MAJOR: u16 = 4;
const VERSION_MINOR: u16 = 4;
const ENCRYPTION_FLAGS_AGILE: u32 = 0x0000_0040;

const DEFAULT_SPIN_COUNT: u32 = 100_000;
const MAX_SPIN_COUNT: u32 = 2_000_000;
const SEGMENT_SIZE: usize = 4096;
const SALT_LEN: usize = 16;
const KEY_LEN: usize = 32;
const BLOCK_LEN: usize = 16;
const HASH_LEN: usize = 64;

const BLOCK_KEY_VERIFIER_HASH_INPUT: [u8; 8] = [0xfe, 0xa7, 0xd2, 0x76, 0x3b, 0x4b, 0x9e, 0x79];
const BLOCK_KEY_VERIFIER_HASH_VALUE: [u8; 8] = [0xd7, 0xaa, 0x0f, 0x6d, 0x30, 0x61, 0x34, 0x4e];
const BLOCK_KEY_ENCRYPTED_KEY_VALUE: [u8; 8] = [0x14, 0x6e, 0x0b, 0xe7, 0xab, 0xac, 0xd0, 0xd6];
const BLOCK_KEY_HMAC_KEY: [u8; 8] = [0x5f, 0xb2, 0xad, 0x01, 0x0c, 0xb9, 0xe1, 0xf6];
const BLOCK_KEY_HMAC_VALUE: [u8; 8] = [0xa0, 0x67, 0x7f, 0x02, 0xb2, 0x2c, 0x84, 0x33];

const CFB_STREAM_INFO: &str = "/EncryptionInfo";
const CFB_STREAM_PACKAGE: &str = "/EncryptedPackage";

pub fn is_ooxml_encrypted_file(path: &Path) -> bool {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let comp = match cfb::CompoundFile::open(file) {
        Ok(c) => c,
        Err(_) => return false,
    };
    comp.exists(CFB_STREAM_INFO) && comp.exists(CFB_STREAM_PACKAGE)
}

pub fn encrypt_ooxml_bytes(plaintext: &[u8], password: &str) -> Result<Vec<u8>> {
    if password.is_empty() {
        bail!("OOXML 加密密码不能为空");
    }
    if plaintext.len() < 4 || &plaintext[..4] != b"PK\x03\x04" {
        bail!("输入字节不是有效的 OOXML/ZIP 文件");
    }

    let mut rng = rand::thread_rng();
    let mut key_data_salt = [0u8; SALT_LEN];
    let mut p_salt = [0u8; SALT_LEN];
    let mut secret_key = Zeroizing::new([0u8; KEY_LEN]);
    let mut verifier_input = [0u8; SALT_LEN];
    let mut hmac_key = Zeroizing::new([0u8; HASH_LEN]);

    rng.fill_bytes(&mut key_data_salt);
    rng.fill_bytes(&mut p_salt);
    rng.fill_bytes(secret_key.as_mut());
    rng.fill_bytes(&mut verifier_input);
    rng.fill_bytes(hmac_key.as_mut());

    let mut encrypted_package = Vec::with_capacity(8 + ((plaintext.len() + 15) / 16) * 16);
    encrypted_package.extend_from_slice(&(plaintext.len() as u64).to_le_bytes());

    for (seg_idx, chunk) in plaintext.chunks(SEGMENT_SIZE).enumerate() {
        let iv = derive_segment_iv(&key_data_salt, seg_idx as u32);
        let enc_chunk = aes256_cbc_encrypt_zero_padded(&secret_key, &iv, chunk)?;
        encrypted_package.extend_from_slice(&enc_chunk);
    }

    let mut mac = <HmacSha512 as Mac>::new_from_slice(&*hmac_key)
        .map_err(|_| anyhow!("初始化 HMAC-SHA512 失败"))?;
    mac.update(&encrypted_package);
    let hmac_value = mac.finalize().into_bytes();

    let iv_hmac_key = derive_key_data_iv(&key_data_salt, &BLOCK_KEY_HMAC_KEY);
    let iv_hmac_val = derive_key_data_iv(&key_data_salt, &BLOCK_KEY_HMAC_VALUE);
    let enc_hmac_key = aes256_cbc_encrypt_zero_padded(&secret_key, &iv_hmac_key, &*hmac_key)?;
    let enc_hmac_val = aes256_cbc_encrypt_zero_padded(&secret_key, &iv_hmac_val, &hmac_value)?;

    let h_spin = spin_hash_password(password, &p_salt, DEFAULT_SPIN_COUNT);
    let k_ver_in = derive_agile_key(&h_spin, &BLOCK_KEY_VERIFIER_HASH_INPUT);
    let k_ver_val = derive_agile_key(&h_spin, &BLOCK_KEY_VERIFIER_HASH_VALUE);
    let k_enc_key = derive_agile_key(&h_spin, &BLOCK_KEY_ENCRYPTED_KEY_VALUE);

    let enc_verifier_input = aes256_cbc_encrypt_zero_padded(&k_ver_in, &p_salt, &verifier_input)?;
    let verifier_hash = Sha512::digest(verifier_input);
    let enc_verifier_hash = aes256_cbc_encrypt_zero_padded(&k_ver_val, &p_salt, &verifier_hash)?;
    let enc_key_value = aes256_cbc_encrypt_zero_padded(&k_enc_key, &p_salt, &*secret_key)?;

    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<encryption xmlns="http://schemas.microsoft.com/office/2006/encryption" xmlns:p="http://schemas.microsoft.com/office/2006/keyEncryptor/password" xmlns:c="http://schemas.microsoft.com/office/2006/keyEncryptor/certificate">
  <keyData saltSize="{salt_len}" blockSize="{block_len}" keyBits="{key_bits}" hashSize="{hash_len}" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="SHA512" saltValue="{kd_salt}"/>
  <dataIntegrity encryptedHmacKey="{e_hk}" encryptedHmacValue="{e_hv}"/>
  <keyEncryptors>
    <keyEncryptor uri="http://schemas.microsoft.com/office/2006/keyEncryptor/password">
      <p:encryptedKey spinCount="{spin}" saltSize="{salt_len}" blockSize="{block_len}" keyBits="{key_bits}" hashSize="{hash_len}" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="SHA512" saltValue="{p_salt}" encryptedVerifierHashInput="{e_vi}" encryptedVerifierHashValue="{e_vv}" encryptedKeyValue="{e_kv}"/>
    </keyEncryptor>
  </keyEncryptors>
</encryption>"#,
        salt_len = SALT_LEN,
        block_len = BLOCK_LEN,
        key_bits = KEY_LEN * 8,
        hash_len = HASH_LEN,
        kd_salt = B64.encode(key_data_salt),
        e_hk = B64.encode(enc_hmac_key),
        e_hv = B64.encode(enc_hmac_val),
        spin = DEFAULT_SPIN_COUNT,
        p_salt = B64.encode(p_salt),
        e_vi = B64.encode(enc_verifier_input),
        e_vv = B64.encode(enc_verifier_hash),
        e_kv = B64.encode(enc_key_value),
    );

    let mut info_stream = Vec::with_capacity(8 + xml.len());
    info_stream.extend_from_slice(&VERSION_MAJOR.to_le_bytes());
    info_stream.extend_from_slice(&VERSION_MINOR.to_le_bytes());
    info_stream.extend_from_slice(&ENCRYPTION_FLAGS_AGILE.to_le_bytes());
    info_stream.extend_from_slice(xml.as_bytes());

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut comp = cfb::CompoundFile::create(&mut cursor)
            .context("创建 OOXML CFB 容器失败")?;
        let mut s_info = comp
            .create_stream(CFB_STREAM_INFO)
            .context("创建 /EncryptionInfo 流失败")?;
        s_info.write_all(&info_stream)?;
        drop(s_info);

        let mut s_pkg = comp
            .create_stream(CFB_STREAM_PACKAGE)
            .context("创建 /EncryptedPackage 流失败")?;
        s_pkg.write_all(&encrypted_package)?;
        drop(s_pkg);
        comp.flush().context("刷新 CFB 容器失败")?;
    }

    Ok(cursor.into_inner())
}

pub fn decrypt_ooxml_bytes(ciphertext_cfb: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>> {
    if password.is_empty() {
        bail!("OOXML 解密密码不能为空");
    }

    let mut comp = cfb::CompoundFile::open(Cursor::new(ciphertext_cfb))
        .context("打开 OOXML CFB 容器失败")?;
    let mut info_bytes = Vec::new();
    comp.open_stream(CFB_STREAM_INFO)
        .context("缺少 /EncryptionInfo 流")?
        .read_to_end(&mut info_bytes)?;
    let mut pkg_bytes = Vec::new();
    comp.open_stream(CFB_STREAM_PACKAGE)
        .context("缺少 /EncryptedPackage 流")?
        .read_to_end(&mut pkg_bytes)?;

    if info_bytes.len() < 8 {
        bail!("/EncryptionInfo 头部长度不足");
    }
    let major = u16::from_le_bytes([info_bytes[0], info_bytes[1]]);
    let minor = u16::from_le_bytes([info_bytes[2], info_bytes[3]]);
    let flags = u32::from_le_bytes([info_bytes[4], info_bytes[5], info_bytes[6], info_bytes[7]]);
    if major != VERSION_MAJOR || minor != VERSION_MINOR || (flags & ENCRYPTION_FLAGS_AGILE) == 0 {
        bail!(
            "暂不支持的 OOXML 加密版本/标志 (major={}, minor={}, flags=0x{:x})",
            major,
            minor,
            flags
        );
    }
    if pkg_bytes.len() < 8 {
        bail!("/EncryptedPackage 长度不足");
    }

    let xml = std::str::from_utf8(&info_bytes[8..])
        .context("/EncryptionInfo XML 不是合法 UTF-8")?;
    let meta = parse_agile_xml(xml)?;
    if meta.spin_count == 0 || meta.spin_count > MAX_SPIN_COUNT {
        bail!("OOXML spinCount 异常: {}", meta.spin_count);
    }

    let h_spin = spin_hash_password(password, &meta.p_salt, meta.spin_count);
    let k_ver_in = derive_agile_key(&h_spin, &BLOCK_KEY_VERIFIER_HASH_INPUT);
    let k_ver_val = derive_agile_key(&h_spin, &BLOCK_KEY_VERIFIER_HASH_VALUE);
    let k_enc_key = derive_agile_key(&h_spin, &BLOCK_KEY_ENCRYPTED_KEY_VALUE);

    let ver_input = aes256_cbc_decrypt(&k_ver_in, &meta.p_salt, &meta.enc_verifier_input)?;
    let ver_hash = aes256_cbc_decrypt(&k_ver_val, &meta.p_salt, &meta.enc_verifier_hash)?;
    let expected_hash = Sha512::digest(&ver_input[..meta.p_salt.len().min(ver_input.len())]);
    if !ct_eq(&ver_hash[..HASH_LEN.min(ver_hash.len())], &expected_hash) {
        bail!("OOXML 密码错误（verifierHashValue 校验失败）");
    }

    let secret_key_raw = aes256_cbc_decrypt(&k_enc_key, &meta.p_salt, &meta.enc_key_value)?;
    if secret_key_raw.len() < KEY_LEN {
        bail!("解密后的 OOXML 主密钥长度不足");
    }
    let secret_key = Zeroizing::new(secret_key_raw[..KEY_LEN].to_vec());

    let iv_hmac_key = derive_key_data_iv(&meta.key_data_salt, &BLOCK_KEY_HMAC_KEY);
    let iv_hmac_val = derive_key_data_iv(&meta.key_data_salt, &BLOCK_KEY_HMAC_VALUE);
    let hmac_key_raw = aes256_cbc_decrypt(&secret_key, &iv_hmac_key, &meta.enc_hmac_key)?;
    let hmac_val_raw = aes256_cbc_decrypt(&secret_key, &iv_hmac_val, &meta.enc_hmac_val)?;
    if hmac_key_raw.len() < HASH_LEN || hmac_val_raw.len() < HASH_LEN {
        bail!("dataIntegrity HMAC 字段长度不足");
    }

    let mut mac = <HmacSha512 as Mac>::new_from_slice(&hmac_key_raw[..HASH_LEN])
        .map_err(|_| anyhow!("初始化 HMAC-SHA512 失败"))?;
    mac.update(&pkg_bytes);
    mac.verify_slice(&hmac_val_raw[..HASH_LEN])
        .map_err(|_| anyhow!("OOXML 数据完整性校验失败（文件可能已被篡改）"))?;

    let orig_len = u64::from_le_bytes(pkg_bytes[..8].try_into().unwrap()) as usize;
    let body = &pkg_bytes[8..];
    if body.len() % BLOCK_LEN != 0 {
        bail!("/EncryptedPackage 密文长度未按 16 字节对齐");
    }

    let mut out = Zeroizing::new(Vec::with_capacity(orig_len));
    for (seg_idx, chunk) in body.chunks(SEGMENT_SIZE).enumerate() {
        let iv = derive_segment_iv(&meta.key_data_salt, seg_idx as u32);
        let dec = aes256_cbc_decrypt(&secret_key, &iv, chunk)?;
        out.extend_from_slice(&dec);
    }
    if out.len() < orig_len {
        bail!("解密后数据长度 ({}) 小于头部记录的原始长度 ({})", out.len(), orig_len);
    }
    out.truncate(orig_len);
    Ok(out)
}

struct AgileMeta {
    key_data_salt: Vec<u8>,
    enc_hmac_key: Vec<u8>,
    enc_hmac_val: Vec<u8>,
    spin_count: u32,
    p_salt: Vec<u8>,
    enc_verifier_input: Vec<u8>,
    enc_verifier_hash: Vec<u8>,
    enc_key_value: Vec<u8>,
}

fn parse_agile_xml(xml: &str) -> Result<AgileMeta> {
    let key_data_tag = extract_tag(xml, "keyData")?;
    let integrity_tag = extract_tag(xml, "dataIntegrity")?;
    let enc_key_tag = extract_tag(xml, "p:encryptedKey")?;

    let spin_count: u32 = extract_attr(enc_key_tag, "spinCount")?
        .parse()
        .context("spinCount 解析失败")?;

    Ok(AgileMeta {
        key_data_salt: b64_attr(key_data_tag, "saltValue")?,
        enc_hmac_key: b64_attr(integrity_tag, "encryptedHmacKey")?,
        enc_hmac_val: b64_attr(integrity_tag, "encryptedHmacValue")?,
        spin_count,
        p_salt: b64_attr(enc_key_tag, "saltValue")?,
        enc_verifier_input: b64_attr(enc_key_tag, "encryptedVerifierHashInput")?,
        enc_verifier_hash: b64_attr(enc_key_tag, "encryptedVerifierHashValue")?,
        enc_key_value: b64_attr(enc_key_tag, "encryptedKeyValue")?,
    })
}

fn extract_tag<'a>(xml: &'a str, tag: &str) -> Result<&'a str> {
    let marker = format!("<{}", tag);
    let start = xml
        .find(&marker)
        .ok_or_else(|| anyhow!("EncryptionInfo XML 缺少标签 <{}>", tag))?;
    let rest = &xml[start..];
    let end = rest
        .find('>')
        .ok_or_else(|| anyhow!("EncryptionInfo XML 标签 <{}> 未闭合", tag))?;
    Ok(&rest[..=end])
}

fn extract_attr<'a>(tag: &'a str, attr: &str) -> Result<&'a str> {
    let needle = format!(r#"{}=""#, attr);
    let start = tag
        .find(&needle)
        .ok_or_else(|| anyhow!("EncryptionInfo XML 缺少属性 {}", attr))?
        + needle.len();
    let rest = &tag[start..];
    let end = rest
        .find('"')
        .ok_or_else(|| anyhow!("EncryptionInfo XML 属性 {} 引号未闭合", attr))?;
    Ok(&rest[..end])
}

fn b64_attr(tag: &str, attr: &str) -> Result<Vec<u8>> {
    let raw = extract_attr(tag, attr)?;
    B64.decode(raw)
        .with_context(|| format!("Base64 解码属性 {} 失败", attr))
}

fn spin_hash_password(password: &str, salt: &[u8], spin_count: u32) -> Zeroizing<[u8; HASH_LEN]> {
    let mut pw_utf16 = Zeroizing::new(Vec::with_capacity(password.len() * 2));
    for unit in password.encode_utf16() {
        pw_utf16.extend_from_slice(&unit.to_le_bytes());
    }
    let mut hasher = Sha512::new();
    hasher.update(salt);
    hasher.update(&*pw_utf16);
    let mut h: [u8; HASH_LEN] = hasher.finalize().into();

    for i in 0..spin_count {
        let mut iter_hasher = Sha512::new();
        iter_hasher.update(i.to_le_bytes());
        iter_hasher.update(h);
        h = iter_hasher.finalize().into();
    }
    Zeroizing::new(h)
}

fn derive_agile_key(h_spin: &[u8; HASH_LEN], block_key: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    let mut hasher = Sha512::new();
    hasher.update(h_spin);
    hasher.update(block_key);
    let digest = hasher.finalize();
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&digest[..KEY_LEN]);
    key
}

fn derive_segment_iv(key_data_salt: &[u8], segment_index: u32) -> [u8; BLOCK_LEN] {
    let mut hasher = Sha512::new();
    hasher.update(key_data_salt);
    hasher.update(segment_index.to_le_bytes());
    let digest = hasher.finalize();
    let mut iv = [0u8; BLOCK_LEN];
    iv.copy_from_slice(&digest[..BLOCK_LEN]);
    iv
}

fn derive_key_data_iv(key_data_salt: &[u8], block_key: &[u8]) -> [u8; BLOCK_LEN] {
    let mut hasher = Sha512::new();
    hasher.update(key_data_salt);
    hasher.update(block_key);
    let digest = hasher.finalize();
    let mut iv = [0u8; BLOCK_LEN];
    iv.copy_from_slice(&digest[..BLOCK_LEN]);
    iv
}

fn aes256_cbc_encrypt_zero_padded(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let padded_len = ((data.len() + BLOCK_LEN - 1) / BLOCK_LEN) * BLOCK_LEN;
    let mut buf = vec![0u8; padded_len.max(BLOCK_LEN)];
    buf[..data.len()].copy_from_slice(data);
    let enc = Aes256CbcEnc::new_from_slices(key, &iv[..BLOCK_LEN])
        .map_err(|_| anyhow!("初始化 AES-256-CBC 加密器失败"))?;
    enc.encrypt_padded_mut::<NoPadding>(&mut buf, buf.len())
        .map_err(|_| anyhow!("AES-256-CBC 加密失败"))?;
    Ok(buf)
}

fn aes256_cbc_decrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(data.to_vec());
    let dec = Aes256CbcDec::new_from_slices(key, &iv[..BLOCK_LEN])
        .map_err(|_| anyhow!("初始化 AES-256-CBC 解密器失败"))?;
    let pt = dec
        .decrypt_padded_mut::<NoPadding>(&mut buf)
        .map_err(|_| anyhow!("AES-256-CBC 解密失败"))?;
    Ok(Zeroizing::new(pt.to_vec()))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_ooxml_bytes(extra_len: usize) -> Vec<u8> {
        let mut v = b"PK\x03\x04\x14\x00\x00\x00".to_vec();
        v.extend(std::iter::repeat(b'X').take(extra_len));
        v
    }

    #[test]
    fn roundtrip_single_and_multi_segment_with_unicode_password() {
        let pw = "机密Excel#2026";
        for extra in [10usize, 4096 + 37] {
            let plain = fake_ooxml_bytes(extra);
            let enc = encrypt_ooxml_bytes(&plain, pw).unwrap();
            let dec = decrypt_ooxml_bytes(&enc, pw).unwrap();
            assert_eq!(&dec[..], &plain[..]);
        }
    }

    #[test]
    fn wrong_password_and_tampering_fail_closed() {
        let plain = fake_ooxml_bytes(512);
        let enc = encrypt_ooxml_bytes(&plain, "Correct#123").unwrap();
        assert!(decrypt_ooxml_bytes(&enc, "Wrong#123").is_err());

        let mut tampered = enc.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(decrypt_ooxml_bytes(&tampered, "Correct#123").is_err());
    }
}
