//! 发送前收集文件：支持单文件、多文件、目录递归。
//!
//! 相对路径规则：以每个输入路径的**父目录**为基准，
//! 目录会保留自身名字与其下结构，例如：
//! - `send /a/b/photo.jpg` → `photo.jpg`
//! - `send /a/b/docs`      → `docs/readme.md`、`docs/img/1.png`

use std::path::{Path, PathBuf};

use crate::error::{CoreError, Result};
use crate::protocol::sanitize_file_name;

#[derive(Debug, Clone)]
pub struct FileEntry {
    pub id: String,
    pub file_name: String,
    /// 使用 `/` 分隔的相对路径，接收端据此还原目录结构
    pub relative_path: String,
    pub size: u64,
    pub abs_path: PathBuf,
}

/// 收集待发送文件。目录会递归展开，符号链接不跟随。
pub fn collect(paths: &[PathBuf]) -> Result<Vec<FileEntry>> {
    let mut out = Vec::new();
    for p in paths {
        let meta = std::fs::metadata(p)
            .map_err(|e| CoreError::InvalidArgument(format!("{}: {e}", p.display())))?;
        let base = p.parent().unwrap_or_else(|| Path::new(""));
        if meta.is_dir() {
            walk(p, base, &mut out)?;
        } else if meta.is_file() {
            push_file(p, base, &mut out)?;
        } else {
            return Err(CoreError::InvalidArgument(format!(
                "unsupported path: {}",
                p.display()
            )));
        }
    }
    Ok(out)
}

fn walk(dir: &Path, base: &Path, out: &mut Vec<FileEntry>) -> Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.filter_map(|e| e.ok()).collect();
    // 排序保证同一批文件在多端顺序一致，便于对比日志
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            walk(&path, base, out)?;
        } else if ft.is_file() {
            push_file(&path, base, out)?;
        }
    }
    Ok(())
}

fn push_file(path: &Path, base: &Path, out: &mut Vec<FileEntry>) -> Result<()> {
    let rel = path.strip_prefix(base).unwrap_or(path);
    let relative_path = rel.to_string_lossy().replace('\\', "/");
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .ok_or_else(|| CoreError::InvalidArgument("no file name".into()))?;
    let size = std::fs::metadata(path)?.len();

    out.push(FileEntry {
        id: format!("f{}", out.len() + 1),
        file_name,
        relative_path,
        size,
        abs_path: path.to_path_buf(),
    });
    Ok(())
}

/// 清洗接收端传来的相对路径：禁止 `..`、绝对路径、盘符。
pub fn sanitize_relative_path(input: &str) -> Result<PathBuf> {
    let mut out = PathBuf::new();
    for seg in input.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(CoreError::PathInvalid(input.to_string()));
        }
        if seg.contains(':') {
            return Err(CoreError::PathInvalid(input.to_string()));
        }
        out.push(sanitize_file_name(seg)?);
    }
    if out.as_os_str().is_empty() {
        return Err(CoreError::PathInvalid(input.to_string()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_dir_recursively() {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = tmp.path().join("docs");
        std::fs::create_dir_all(root.join("img")).expect("mkdir");
        std::fs::write(root.join("readme.md"), b"hi").expect("write");
        std::fs::write(root.join("img/1.png"), b"png").expect("write");

        let files = collect(&[root]).expect("collect");
        let mut paths: Vec<String> = files.into_iter().map(|f| f.relative_path).collect();
        paths.sort();
        assert_eq!(paths, vec!["docs/img/1.png", "docs/readme.md"]);
    }

    #[test]
    fn sanitize_blocks_traversal() {
        assert!(sanitize_relative_path("../etc/passwd").is_err());
        assert!(sanitize_relative_path("a/../../b").is_err());
        assert!(sanitize_relative_path("C:/windows").is_err());
        assert_eq!(
            sanitize_relative_path("docs/img/1.png").expect("ok"),
            PathBuf::from("docs").join("img").join("1.png")
        );
    }
}
