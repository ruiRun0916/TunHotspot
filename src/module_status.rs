//! Updates `module.prop`'s `description=` prefix with live sharing status so
//! KernelSU / APatch / Magisk module lists reflect current state at a glance.
//!
//! Only writes when the rendered line changes (zero extra disk I/O during steady
//! state) and uses atomic temp-file + rename to avoid half-written files.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const EXPECTED_MODULE_ID: &str = "id=vpnhotspot_ksu";

pub struct ModuleStatusUpdater {
    prop_path: Option<PathBuf>,
    last_prefix: Option<Option<String>>,
}

impl ModuleStatusUpdater {
    pub fn discover() -> Self {
        let prop_path = env::current_exe()
            .ok()
            .and_then(|p| p.parent().and_then(Path::parent).map(|d| d.join("module.prop")))
            .filter(|p| is_our_module_prop(p));
        Self {
            prop_path,
            last_prefix: None,
        }
    }

    #[cfg(test)]
    fn with_path(prop_path: PathBuf) -> Self {
        let prop_path = is_our_module_prop(&prop_path).then_some(prop_path);
        Self {
            prop_path,
            last_prefix: None,
        }
    }

    /// Updates `module.prop` description prefix. `None` strips the live prefix and
    /// restores the base description.
    pub fn update(&mut self, prefix: Option<&str>) {
        let Some(path) = self.prop_path.as_ref() else {
            return;
        };
        let desired = prefix.map(ToString::to_string);
        if self.last_prefix.as_ref() == Some(&desired) {
            return;
        }
        if rewrite_description_prefix(path, prefix).is_ok() {
            self.last_prefix = Some(desired);
        }
    }
}

pub fn format_status_prefix(
    mode: &str,
    upstreams: &[String],
    downstreams: &[String],
) -> String {
    match mode {
        "disabled" => "【⏸ 已暂停】".to_string(),
        "idle" => "【✅ 待机 · 未开热点】".to_string(),
        "vpn" => {
            let up = if upstreams.is_empty() {
                "TUN".to_string()
            } else {
                upstreams.join("+")
            };
            let down = if downstreams.is_empty() {
                "热点".to_string()
            } else {
                downstreams.join("+")
            };
            format!("【🟢 共享中 · {up} → {down}】")
        }
        "fallback" => "【🟡 代理未连接 · 直连共享】".to_string(),
        "blocked" => "【🔴 代理未连接 · 已阻断】".to_string(),
        "grace" => "【🟠 代理重连中】".to_string(),
        "stopped" => "【⏹ 已停止】".to_string(),
        other => format!("【{other}】"),
    }
}

fn is_our_module_prop(path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    raw.lines().any(|l| l.trim() == EXPECTED_MODULE_ID)
}

fn strip_existing_prefix(desc: &str) -> &str {
    let trimmed = desc.trim_start();
    if let Some(rest) = trimmed.strip_prefix('【') {
        if let Some(end) = rest.find('】') {
            return rest[end + '】'.len_utf8()..].trim_start();
        }
    }
    trimmed
}

fn rewrite_description_prefix(path: &Path, prefix: Option<&str>) -> std::io::Result<()> {
    let raw = fs::read_to_string(path)?;
    let mut changed = false;
    let mut out = String::with_capacity(raw.len() + 64);

    for line in raw.split_inclusive('\n') {
        let (content, ending) = match line.strip_suffix("\r\n") {
            Some(c) => (c, "\r\n"),
            None => match line.strip_suffix('\n') {
                Some(c) => (c, "\n"),
                None => (line, ""),
            },
        };
        if let Some(desc) = content.strip_prefix("description=") {
            let base = strip_existing_prefix(desc);
            let next_line = match prefix {
                Some(p) if !p.is_empty() => format!("description={p} {base}"),
                _ => format!("description={base}"),
            };
            if next_line != content {
                changed = true;
            }
            out.push_str(&next_line);
            out.push_str(ending);
        } else {
            out.push_str(line);
        }
    }

    if !changed {
        return Ok(());
    }

    let tmp_name = format!("module.prop.tmp.{}", std::process::id());
    let tmp_path = path.with_file_name(tmp_name);
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o644)
            .open(&tmp_path)?;
        f.write_all(out.as_bytes())?;
        f.sync_all()?;
    }
    let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o644));
    fs::rename(&tmp_path, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_and_rewrite_module_prop() {
        let dir = std::env::temp_dir().join(format!("vpnhs_prop_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let prop = dir.join("module.prop");
        fs::write(
            &prop,
            "id=vpnhotspot_ksu\nname=TunHotspot (Rust)\nversion=v2.1.0\ndescription=基础描述文本\n",
        )
        .unwrap();

        let mut u = ModuleStatusUpdater::with_path(prop.clone());
        let p1 = format_status_prefix("vpn", &["tun0".into()], &["wlan2".into()]);
        assert_eq!(p1, "【🟢 共享中 · tun0 → wlan2】");
        u.update(Some(&p1));
        let c1 = fs::read_to_string(&prop).unwrap();
        assert!(c1.contains("description=【🟢 共享中 · tun0 → wlan2】 基础描述文本\n"));

        // Updating to another prefix replaces previous prefix without duplicating
        let p2 = format_status_prefix("grace", &[], &["wlan2".into()]);
        u.update(Some(&p2));
        let c2 = fs::read_to_string(&prop).unwrap();
        assert!(c2.contains("description=【🟠 代理重连中】 基础描述文本\n"));
        assert!(!c2.contains("共享中"));

        // Disabling restores exact base description
        u.update(None);
        let c3 = fs::read_to_string(&prop).unwrap();
        assert!(c3.contains("description=基础描述文本\n"));

        // Non-matching module.prop is ignored
        let other = dir.join("other.prop");
        fs::write(&other, "id=other_mod\ndescription=keep me\n").unwrap();
        let mut u2 = ModuleStatusUpdater::with_path(other.clone());
        u2.update(Some("【TEST】"));
        assert_eq!(
            fs::read_to_string(&other).unwrap(),
            "id=other_mod\ndescription=keep me\n"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
