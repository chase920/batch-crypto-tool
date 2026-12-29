//! AES-256-GCM 加密审计日志模块（`rust/src/journal.rs`）。
//!
//! 设计目标：
//! - 为批量加解密任务记录受密码保护的审计日志（包含文件路径、操作类型、状态、
//!   加解密前后的 SHA-256 以及该条目的密码），避免明文密码落盘。
//! - 每条记录使用独立的随机 16 字节盐与 12 字节 GCM Nonce 加密为自描述二进制块，
//!   并以小写 hex 行格式追加到 JSONL 文件，确保换行安全、单行损坏不影响其余记录读取。
//! - 密码派生采用 PBKDF2-HMAC-SHA256，密钥与明文密码在释放时通过 `zeroize` 清零。
//! - 头部字节（Magic + Version + Iterations + Salt + Nonce）全部作为 AES-256-GCM AAD，
//!   任何字节篡改都会在认证解密阶段直接报错。

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, bail, Context, Result};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use zeroize::{Zeroize, Zeroizing};

pub const JOURNAL_MAGIC: &[u8; 8] = b"BCTJRNL1";
pub const JOURNAL_VERSION: u8 = 1;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const KEY_LEN: usize = 32;
pub const TAG_LEN: usize = 16;
pub const DEFAULT_PBKDF2_ITERS: u32 = 210_000;
pub const MIN_PBKDF2_ITERS: u32 = 100_000;
pub const MAX_PBKDF2_ITERS: u32 = 5_000_000;
pub const HEADER_LEN: usize = 8 + 1 + 4 + SALT_LEN + NONCE_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalOperation {
    Encrypt,
    Decrypt,
    Verify,
    Skip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalStatus {
    Succeeded,
    Failed,
    Skipped,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub id: String,
    pub job_id: String,
    pub timestamp_ms: u64,
    pub source_path: String,
    pub output_path: Option<String>,
    pub operation: JournalOperation,
    pub status: JournalStatus,
    pub password: Option<String>,
    pub sha256_before: Option<String>,
    pub sha256_after: Option<String>,
    pub message: Option<String>,
}

impl fmt::Debug for JournalEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JournalEntry")
            .field("id", &self.id)
            .field("job_id", &self.job_id)
            .field("timestamp_ms", &self.timestamp_ms)
            .field("source_path", &self.source_path)
            .field("output_path", &self.output_path)
            .field("operation", &self.operation)
            .field("status", &self.status)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("sha256_before", &self.sha256_before)
            .field("sha256_after", &self.sha256_after)
            .field("message", &self.message)
            .finish()
    }
}

impl Drop for JournalEntry {
    fn drop(&mut self) {
        if let Some(ref mut pw) = self.password {
            pw.zeroize();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalEnvelopeLine {
    format: String,
    id: String,
    job_id: String,
    timestamp_ms: u64,
    envelope_hex: String,
    envelope_sha256: String,
}

#[derive(Debug)]
pub struct JournalLoadReport {
    pub entries: Vec<JournalEntry>,
    pub corrupted_lines: Vec<(usize, String)>,
}

pub fn seal_bytes(master_password: &str, plaintext: &[u8], iterations: u32) -> Result<Vec<u8>> {
    if master_password.is_empty() {
        bail!("审计日志主密码不能为空");
    }
    if !(MIN_PBKDF2_ITERS..=MAX_PBKDF2_ITERS).contains(&iterations) {
        bail!(
            "PBKDF2 迭代次数超出安全范围 ({}..={})",
            MIN_PBKDF2_ITERS,
            MAX_PBKDF2_ITERS
        );
    }

    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    let key = derive_key(master_password, &salt, iterations);
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(JOURNAL_MAGIC);
    header.push(JOURNAL_VERSION);
    header.extend_from_slice(&iterations.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce_bytes);

    let cipher = Aes256Gcm::new_from_slice(&*key)
        .map_err(|_| anyhow!("初始化 AES-256-GCM 密码器失败"))?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &header,
            },
        )
        .map_err(|_| anyhow!("审计日志 AES-256-GCM 加密失败"))?;

    let mut out = Vec::with_capacity(header.len() + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn open_bytes(master_password: &str, envelope: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if master_password.is_empty() {
        bail!("审计日志主密码不能为空");
    }
    if envelope.len() < HEADER_LEN + TAG_LEN {
        bail!("审计日志密文信封长度不足（可能已截断）");
    }
    let header = &envelope[..HEADER_LEN];
    if &header[..8] != JOURNAL_MAGIC {
        bail!("审计日志 Magic 不匹配");
    }
    if header[8] != JOURNAL_VERSION {
        bail!("不支持的审计日志版本: {}", header[8]);
    }
    let mut iter_bytes = [0u8; 4];
    iter_bytes.copy_from_slice(&header[9..13]);
    let iterations = u32::from_be_bytes(iter_bytes);
    if !(MIN_PBKDF2_ITERS..=MAX_PBKDF2_ITERS).contains(&iterations) {
        bail!("审计日志中的迭代次数异常: {}", iterations);
    }

    let salt = &header[13..13 + SALT_LEN];
    let nonce_bytes = &header[13 + SALT_LEN..HEADER_LEN];
    let ciphertext = &envelope[HEADER_LEN..];

    let key = derive_key(master_password, salt, iterations);
    let cipher = Aes256Gcm::new_from_slice(&*key)
        .map_err(|_| anyhow!("初始化 AES-256-GCM 密码器失败"))?;
    let nonce = Nonce::from_slice(nonce_bytes);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: header,
            },
        )
        .map_err(|_| anyhow!("审计日志认证解密失败（密码错误或数据被篡改）"))?;

    Ok(Zeroizing::new(plaintext))
}

pub fn append_entry(
    path: &Path,
    master_password: &str,
    entry: &JournalEntry,
    iterations: u32,
) -> Result<()> {
    let plaintext = Zeroizing::new(
        serde_json::to_vec(entry).context("序列化审计日志条目失败")?,
    );
    let envelope = seal_bytes(master_password, &plaintext, iterations)?;
    let envelope_sha256 = sha256_hex(&envelope);
    let envelope_hex = to_hex(&envelope);

    let line_obj = JournalEnvelopeLine {
        format: "BCTJRNL1".to_string(),
        id: entry.id.clone(),
        job_id: entry.job_id.clone(),
        timestamp_ms: entry.timestamp_ms,
        envelope_hex,
        envelope_sha256,
    };
    let mut line = serde_json::to_string(&line_obj).context("序列化审计日志信封行失败")?;
    line.push('\n');

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("创建审计日志目录失败: {}", parent.display()))?;
        }
    }

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("打开审计日志文件失败: {}", path.display()))?;
    file.write_all(line.as_bytes())
        .with_context(|| format!("写入审计日志文件失败: {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("同步审计日志文件失败: {}", path.display()))?;
    Ok(())
}

pub fn load_entries(path: &Path, master_password: &str) -> Result<JournalLoadReport> {
    let file = File::open(path)
        .with_context(|| format!("打开审计日志文件失败: {}", path.display()))?;
    let reader = BufReader::new(file);

    let mut entries = Vec::new();
    let mut corrupted_lines = Vec::new();

    for (idx, line_res) in reader.lines().enumerate() {
        let line_no = idx + 1;
        let line = match line_res {
            Ok(l) => l,
            Err(err) => {
                corrupted_lines.push((line_no, format!("读取行失败: {}", err)));
                continue;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let env_line: JournalEnvelopeLine = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                corrupted_lines.push((line_no, format!("信封 JSON 解析失败: {}", err)));
                continue;
            }
        };
        if env_line.format != "BCTJRNL1" {
            corrupted_lines.push((line_no, format!("未知日志格式标记: {}", env_line.format)));
            continue;
        }

        let envelope = match from_hex(&env_line.envelope_hex) {
            Ok(b) => b,
            Err(err) => {
                corrupted_lines.push((line_no, format!("信封 hex 解码失败: {}", err)));
                continue;
            }
        };
        let actual_sha = sha256_hex(&envelope);
        if actual_sha != env_line.envelope_sha256 {
            corrupted_lines.push((line_no, "信封 SHA-256 校验不一致".to_string()));
            continue;
        }

        let plaintext = match open_bytes(master_password, &envelope) {
            Ok(p) => p,
            Err(err) => {
                corrupted_lines.push((line_no, err.to_string()));
                continue;
            }
        };

        match serde_json::from_slice::<JournalEntry>(&plaintext) {
            Ok(entry) => entries.push(entry),
            Err(err) => {
                corrupted_lines.push((line_no, format!("条目 JSON 解析失败: {}", err)));
            }
        }
    }

    Ok(JournalLoadReport {
        entries,
        corrupted_lines,
    })
}

pub fn rewrite_entries_atomically(
    path: &Path,
    master_password: &str,
    entries: &[JournalEntry],
    iterations: u32,
) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("创建审计日志目录失败: {}", parent.display()))?;
    }
    let mut tmp = NamedTempFile::new_in(parent).context("创建临时审计日志文件失败")?;

    for entry in entries {
        let plaintext = Zeroizing::new(
            serde_json::to_vec(entry).context("序列化审计日志条目失败")?,
        );
        let envelope = seal_bytes(master_password, &plaintext, iterations)?;
        let line_obj = JournalEnvelopeLine {
            format: "BCTJRNL1".to_string(),
            id: entry.id.clone(),
            job_id: entry.job_id.clone(),
            timestamp_ms: entry.timestamp_ms,
            envelope_sha256: sha256_hex(&envelope),
            envelope_hex: to_hex(&envelope),
        };
        let mut line = serde_json::to_string(&line_obj).context("序列化审计日志信封行失败")?;
        line.push('\n');
        tmp.write_all(line.as_bytes())
            .context("写入临时审计日志文件失败")?;
    }

    tmp.as_file()
        .sync_all()
        .context("同步临时审计日志文件失败")?;
    tmp.persist(path)
        .map_err(|err| anyhow!("原子提交审计日志文件失败: {}", err.error))?;
    Ok(())
}

fn derive_key(password: &str, salt: &[u8], iterations: u32) -> Zeroizing<[u8; KEY_LEN]> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iterations, key.as_mut());
    key
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    to_hex(&digest)
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn from_hex(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        bail!("hex 字符串长度必须为偶数");
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let hi = hex_val(chunk[0])?;
        let lo = hex_val(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("无效 hex 字符: {}", b as char),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_entry(id: &str, pw: &str) -> JournalEntry {
        JournalEntry {
            id: id.to_string(),
            job_id: "job-001".to_string(),
            timestamp_ms: 1_766_990_000_000,
            source_path: "/资料/财务报表.xlsx".to_string(),
            output_path: Some("/资料/财务报表.protected.xlsx".to_string()),
            operation: JournalOperation::Encrypt,
            status: JournalStatus::Succeeded,
            password: Some(pw.to_string()),
            sha256_before: Some("aaa".to_string()),
            sha256_after: Some("bbb".to_string()),
            message: None,
        }
    }

    #[test]
    fn seal_and_open_roundtrip() {
        let pw = "MasterPass#2026";
        let secret = "秘密载荷-中文UTF8".as_bytes();
        let sealed = seal_bytes(pw, secret, MIN_PBKDF2_ITERS).unwrap();
        let opened = open_bytes(pw, &sealed).unwrap();
        assert_eq!(&opened[..], secret);
    }

    #[test]
    fn wrong_password_and_tampering_fail() {
        let pw = "MasterPass#2026";
        let sealed = seal_bytes(pw, b"secret", MIN_PBKDF2_ITERS).unwrap();
        assert!(open_bytes("WrongPass", &sealed).is_err());

        let mut tampered_header = sealed.clone();
        tampered_header[15] ^= 0x01;
        assert!(open_bytes(pw, &tampered_header).is_err());

        let mut tampered_ct = sealed.clone();
        let last = tampered_ct.len() - 1;
        tampered_ct[last] ^= 0x80;
        assert!(open_bytes(pw, &tampered_ct).is_err());

        assert!(open_bytes(pw, &sealed[..HEADER_LEN]).is_err());
    }

    #[test]
    fn debug_redacts_password() {
        let entry = sample_entry("e1", "TopSecretPassword!");
        let dbg = format!("{:?}", entry);
        assert!(!dbg.contains("TopSecretPassword!"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn append_load_and_isolate_corrupted_line() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("audit.jsonl");
        let master = "AuditMaster!2026";

        let e1 = sample_entry("e1", "pw-1");
        let e2 = sample_entry("e2", "pw-2");
        append_entry(&log_path, master, &e1, MIN_PBKDF2_ITERS).unwrap();
        append_entry(&log_path, master, &e2, MIN_PBKDF2_ITERS).unwrap();

        let raw = std::fs::read_to_string(&log_path).unwrap();
        assert!(!raw.contains("pw-1"));
        assert!(!raw.contains("pw-2"));
        assert!(!raw.contains("财务报表.xlsx"));

        let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
        writeln!(f, "{{broken-json").unwrap();

        let report = load_entries(&log_path, master).unwrap();
        assert_eq!(report.entries.len(), 2);
        assert_eq!(report.entries[0].password.as_deref(), Some("pw-1"));
        assert_eq!(report.entries[1].password.as_deref(), Some("pw-2"));
        assert_eq!(report.corrupted_lines.len(), 1);
        assert_eq!(report.corrupted_lines[0].0, 3);
    }

    #[test]
    fn rewrite_entries_atomically_replaces_file() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("audit.jsonl");
        let master = "AuditMaster!2026";

        let entries = vec![sample_entry("e1", "p1"), sample_entry("e2", "p2")];
        rewrite_entries_atomically(&log_path, master, &entries, MIN_PBKDF2_ITERS).unwrap();

        let report = load_entries(&log_path, master).unwrap();
        assert_eq!(report.entries, entries);
        assert!(report.corrupted_lines.is_empty());
    }
}
