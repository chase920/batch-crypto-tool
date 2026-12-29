//! 随机密码生成与密码清单导入模块（`rust/src/password_policy.rs`）。
//!
//! 对应 `RUST_PORTING_MATRIX.md` 中的两项业务能力：
//! - 随机密码生成与显式覆盖策略（`overwrite_existing`）。
//! - 密码清单（CSV / TSV）导入、UTF-8 BOM / CRLF 兼容、表头识别与冲突检测。
//!
//! 安全约束：
//! - 密码字符选取使用 `rand::Rng`（OS 熵源播种），并确保至少包含各启用字符集中的一个字符，
//!   随后使用 Fisher-Yates 洗牌打散位置。
//! - 默认符号集限定为 PDF / Office / WinZip AES 通用的安全 ASCII 符号，避免触发
//!   ISO 32000-2 R6 SASLprep（`stringprep`）拒绝或命令行转义问题。
//! - 内存中的密码字段在 `Drop` 时执行 `zeroize`，且 `Debug` 输出始终脱敏为 `[REDACTED]`。

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use anyhow::{bail, Context, Result};
use rand::seq::SliceRandom;
use rand::Rng;
use zeroize::{Zeroize, Zeroizing};

const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const UPPER_ALL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const LOWER_ALL: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const DIGITS: &[u8] = b"23456789";
const DIGITS_ALL: &[u8] = b"0123456789";
/// 兼容 PDF SASLprep、Office Agile 与 WinZip AES 的安全 ASCII 符号。
const SAFE_SYMBOLS: &[u8] = b"!@#$%^&*-_=+";

/// 随机密码生成配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordGenOptions {
    /// 密码长度（必须 >= 8 且 >= 启用的字符集数量）。
    pub length: usize,
    pub include_upper: bool,
    pub include_lower: bool,
    pub include_digits: bool,
    pub include_symbols: bool,
    /// 是否排除易混淆字符（`0`, `O`, `1`, `l`, `I`）。
    pub exclude_ambiguous: bool,
}

impl Default for PasswordGenOptions {
    fn default() -> Self {
        Self {
            length: 16,
            include_upper: true,
            include_lower: true,
            include_digits: true,
            include_symbols: true,
            exclude_ambiguous: true,
        }
    }
}

/// 单条密码清单记录（析构自动清零，`Debug` 自动脱敏）。
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordRecord {
    pub path: String,
    pub password: String,
    /// 来源说明（如 `"imported"` 或 `"generated"`）。
    pub source: &'static str,
}

impl fmt::Debug for PasswordRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordRecord")
            .field("path", &self.path)
            .field("password", &"[REDACTED]")
            .field("source", &self.source)
            .finish()
    }
}

impl Drop for PasswordRecord {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

/// 密码清单导入结果。
#[derive(Debug)]
pub struct PasswordListImport {
    /// 归一化路径 -> 密码记录。
    pub records: BTreeMap<String, PasswordRecord>,
    /// 导入过程中发现的冲突或无效行（1-based 行号, 原因）。
    pub warnings: Vec<(usize, String)>,
}

/// 生成满足策略的随机密码。
pub fn generate_password(opts: &PasswordGenOptions) -> Result<Zeroizing<String>> {
    if opts.length < 8 {
        bail!("密码长度至少为 8 位（当前: {}）", opts.length);
    }

    let mut sets: Vec<&[u8]> = Vec::with_capacity(4);
    if opts.include_upper {
        sets.push(if opts.exclude_ambiguous { UPPER } else { UPPER_ALL });
    }
    if opts.include_lower {
        sets.push(if opts.exclude_ambiguous { LOWER } else { LOWER_ALL });
    }
    if opts.include_digits {
        sets.push(if opts.exclude_ambiguous { DIGITS } else { DIGITS_ALL });
    }
    if opts.include_symbols {
        sets.push(SAFE_SYMBOLS);
    }

    if sets.is_empty() {
        bail!("至少需要启用一种字符集");
    }
    if opts.length < sets.len() {
        bail!(
            "密码长度 ({}) 不能小于启用的字符集数量 ({})",
            opts.length,
            sets.len()
        );
    }

    let mut pool = Vec::new();
    for set in &sets {
        pool.extend_from_slice(set);
    }

    let mut rng = rand::thread_rng();
    let mut chars: Vec<u8> = Vec::with_capacity(opts.length);

    // 每个启用的字符集至少抽取一个字符。
    for set in &sets {
        let idx = rng.gen_range(0..set.len());
        chars.push(set[idx]);
    }
    // 剩余位置从总字符池中均匀抽取。
    while chars.len() < opts.length {
        let idx = rng.gen_range(0..pool.len());
        chars.push(pool[idx]);
    }

    chars.shuffle(&mut rng);
    let pw = String::from_utf8(chars).context("生成的密码不是合法 UTF-8")?;
    Ok(Zeroizing::new(pw))
}

/// 为一批文件路径分配随机密码；支持显式控制是否覆盖已有密码。
///
/// 返回本次新生成或覆盖的条目数量。
pub fn assign_random_passwords(
    map: &mut BTreeMap<String, PasswordRecord>,
    paths: &[String],
    opts: &PasswordGenOptions,
    overwrite_existing: bool,
) -> Result<usize> {
    let mut updated = 0usize;
    for raw_path in paths {
        let key = normalize_path_key(raw_path);
        if key.is_empty() {
            continue;
        }
        if !overwrite_existing && map.contains_key(&key) {
            continue;
        }
        let pw = generate_password(opts)?;
        map.insert(
            key.clone(),
            PasswordRecord {
                path: key,
                password: (*pw).clone(),
                source: "generated",
            },
        );
        updated += 1;
    }
    Ok(updated)
}

/// 从 CSV / TSV 文件导入密码清单。
pub fn import_password_list_file(path: &Path) -> Result<PasswordListImport> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("读取密码清单文件失败: {}", path.display()))?;
    let delimiter = match path.extension().and_then(|e| e.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("tsv") => '\t',
        _ => {
            let first = content.lines().next().unwrap_or("");
            if first.contains('\t') && !first.contains(',') {
                '\t'
            } else {
                ','
            }
        }
    };
    import_password_list_str(&content, delimiter)
}

/// 从 CSV / TSV 文本内容导入密码清单（支持 UTF-8 BOM、CRLF、双引号字段与中英文表头）。
pub fn import_password_list_str(content: &str, delimiter: char) -> Result<PasswordListImport> {
    let stripped = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut records = BTreeMap::new();
    let mut warnings = Vec::new();

    let mut path_col: Option<usize> = None;
    let mut pass_col: Option<usize> = None;

    for (idx, raw_line) in stripped.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let cols = parse_delimited_line(line, delimiter);

        if path_col.is_none() || pass_col.is_none() {
            if let (Some(p_idx), Some(k_idx)) = detect_header_columns(&cols) {
                path_col = Some(p_idx);
                pass_col = Some(k_idx);
                continue;
            }
            // 无显式表头时，默认第 0 列为路径、第 1 列为密码。
            if cols.len() >= 2 {
                path_col = Some(0);
                pass_col = Some(1);
            } else {
                warnings.push((line_no, "列数不足，无法识别路径与密码列".to_string()));
                continue;
            }
        }

        let p_i = path_col.unwrap();
        let k_i = pass_col.unwrap();
        let raw_path = cols.get(p_i).map(|s| s.trim()).unwrap_or("");
        let raw_pass = cols.get(k_i).map(|s| s.trim()).unwrap_or("");

        if raw_path.is_empty() {
            warnings.push((line_no, "文件路径为空，已跳过".to_string()));
            continue;
        }
        if raw_pass.is_empty() {
            warnings.push((line_no, format!("文件 {} 的密码为空，已跳过", raw_path)));
            continue;
        }

        let key = normalize_path_key(raw_path);
        if records.contains_key(&key) {
            warnings.push((
                line_no,
                format!("检测到重复路径 {}，已保留后出现的记录", raw_path),
            ));
        }

        records.insert(
            key.clone(),
            PasswordRecord {
                path: key,
                password: raw_pass.to_string(),
                source: "imported",
            },
        );
    }

    Ok(PasswordListImport { records, warnings })
}

/// 路径归一化：统一路径分隔符为 `/`，去除首尾空白及 Windows 长路径前缀 `\\?\`。
pub fn normalize_path_key(raw: &str) -> String {
    let trimmed = raw.trim();
    let no_prefix = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    no_prefix.replace('\\', "/")
}

fn detect_header_columns(cols: &[String]) -> (Option<usize>, Option<usize>) {
    let mut path_idx = None;
    let mut pass_idx = None;

    for (i, col) in cols.iter().enumerate() {
        let norm = col.trim().to_ascii_lowercase();
        if path_idx.is_none()
            && matches!(
                norm.as_str(),
                "path" | "file" | "file_path" | "source_path" | "filepath"
            )
            || matches!(col.trim(), "文件路径" | "路径" | "源文件" | "文件")
        {
            path_idx = Some(i);
        }
        if pass_idx.is_none()
            && matches!(norm.as_str(), "password" | "pass" | "pwd" | "key")
            || matches!(col.trim(), "密码" | "口令" | "密钥")
        {
            pass_idx = Some(i);
        }
    }

    (path_idx, pass_idx)
}

/// 轻量 RFC-4180 风格单行分隔解析器（支持双引号包裹及 `""` 转义）。
fn parse_delimited_line(line: &str, delimiter: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' && cur.is_empty() {
            in_quotes = true;
        } else if c == delimiter {
            out.push(cur);
            cur = String::new();
        } else {
            cur.push(c);
        }
    }
    out.push(cur);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_password_meets_character_classes_and_excludes_ambiguous() {
        let opts = PasswordGenOptions {
            length: 20,
            exclude_ambiguous: true,
            ..Default::default()
        };
        for _ in 0..20 {
            let pw = generate_password(&opts).unwrap();
            assert_eq!(pw.len(), 20);
            assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
            assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
            assert!(pw.chars().any(|c| c.is_ascii_digit()));
            assert!(pw.bytes().any(|b| SAFE_SYMBOLS.contains(&b)));
            for bad in ['0', 'O', '1', 'l', 'I'] {
                assert!(!pw.contains(bad), "不应包含易混淆字符: {}", bad);
            }
        }
    }

    #[test]
    fn assign_random_respects_overwrite_flag() {
        let mut map = BTreeMap::new();
        let p = "D:\\docs\\report.xlsx".to_string();
        let norm = normalize_path_key(&p);
        map.insert(
            norm.clone(),
            PasswordRecord {
                path: norm.clone(),
                password: "OldPassword!1".to_string(),
                source: "imported",
            },
        );

        let opts = PasswordGenOptions::default();
        let skipped = assign_random_passwords(&mut map, &[p.clone()], &opts, false).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(map.get(&norm).unwrap().password, "OldPassword!1");

        let replaced = assign_random_passwords(&mut map, &[p], &opts, true).unwrap();
        assert_eq!(replaced, 1);
        assert_ne!(map.get(&norm).unwrap().password, "OldPassword!1");
        assert_eq!(map.get(&norm).unwrap().source, "generated");
    }

    #[test]
    fn import_csv_handles_bom_crlf_quotes_and_duplicates() {
        let csv = "\u{feff}文件路径,备注,密码\r\n\
                   \"C:\\资料\\A,1.xlsx\",财务,PassA#123\r\n\
                   C:\\资料\\B.pdf,合同,\r\n\
                   C:/资料/A,1.xlsx,财务,PassA#999\r\n";

        let res = import_password_list_str(csv, ',').unwrap();
        assert_eq!(res.records.len(), 1);
        let rec = res.records.get("C:/资料/A,1.xlsx").unwrap();
        assert_eq!(rec.password, "PassA#999");
        assert_eq!(res.warnings.len(), 2); // 1 条空密码跳过 + 1 条重复路径提示
    }

    #[test]
    fn debug_redacts_password_record() {
        let rec = PasswordRecord {
            path: "/a.pdf".to_string(),
            password: "UltraSecret!99".to_string(),
            source: "imported",
        };
        let dbg = format!("{:?}", rec);
        assert!(!dbg.contains("UltraSecret!99"));
        assert!(dbg.contains("[REDACTED]"));
    }
}
