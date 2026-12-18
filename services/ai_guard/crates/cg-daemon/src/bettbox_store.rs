//! Bettbox 外部控制器自定义凭据的 DPAPI 加密持久化存储（`bettbox.json`）。
//!
//! 为什么独立于 `config.json` 存储：
//! - `config.json` 会完整进入内存快照 `GuardSnapshot` 并通过 Named Pipe 返回给前端；
//! - 将控制密码单独使用 `DpapiScope::LocalMachine` 加密保存在 `bettbox.json` 中，可确保明文密钥永远不会出现在 IPC 报文、日志或脱敏诊断包中。

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use cg_platform::bettbox_win::{
    default_landing_slots_secret, landing_group_for_slot, normalize_user_controller_input,
    CustomControllerOverride, LandingSlotSecret, LANDING_SLOT_CODES,
};
use cg_platform::crypto_win::{protect_str_base64, unprotect_str_base64, DpapiScope};
use cg_protocol::{LandingSlotInput, LandingSlotPublic};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

pub const BETTBOX_STORE_FILE: &str = "bettbox.json";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct StoredLandingSlot {
    slot: String,
    name: String,
    enabled: bool,
    server: String,
    port: u16,
    username: String,
    password_enc: String,
    udp: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct StoredBettbox {
    controller_url_enc: String,
    secret_enc: String,
    landing_slots: Vec<StoredLandingSlot>,
    landing_slots_managed: bool,
    slots_dirty_since_export: bool,
    last_exported_template_ver: String,
}

fn encrypt_field(plain: &str) -> Result<String, String> {
    let trimmed = plain.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    protect_str_base64(trimmed, DpapiScope::LocalMachine)
        .map_err(|e| format!("DPAPI 加密 Bettbox 连接器凭据失败：{e}"))
}

fn decrypt_field(enc: &str) -> Option<String> {
    let trimmed = enc.trim();
    if trimmed.is_empty() {
        return None;
    }
    unprotect_str_base64(trimmed)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

// SOCKS authentication bytes are significant. Controller fields retain their existing normalization.
fn encrypt_landing_password(plain: &str) -> Result<String, String> {
    if plain.is_empty() {
        return Ok(String::new());
    }
    protect_str_base64(plain, DpapiScope::LocalMachine)
        .map_err(|e| format!("DPAPI 加密住宅凭据失败：{e}"))
}

fn decrypt_landing_password(enc: &str) -> Option<String> {
    if enc.is_empty() {
        None
    } else {
        unprotect_str_base64(enc).ok()
    }
}

/// 线程安全的 Bettbox 连接器 DPAPI 凭据管理器。
pub struct BettboxStore {
    path: PathBuf,
    state: Mutex<StoredBettbox>,
}

impl BettboxStore {
    /// 从守护进程数据目录加载（文件不存在或损坏时安全回退为空配置）。
    pub fn load(data_dir: &Path) -> Self {
        let path = data_dir.join(BETTBOX_STORE_FILE);
        let stored = fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<StoredBettbox>(&raw).ok())
            .unwrap_or_default();
        Self {
            path,
            state: Mutex::new(stored),
        }
    }

    fn persist_locked(&self, st: &StoredBettbox) -> Result<(), String> {
        let parent = self
            .path
            .parent()
            .ok_or_else(|| "Bettbox 凭据存储路径缺少父目录".to_string())?;
        crate::journal::ensure_secure_data_dir(parent)?;
        let bytes = serde_json::to_vec_pretty(st)
            .map_err(|e| format!("序列化 Bettbox 凭据配置失败：{e}"))?;
        let mut tmp = NamedTempFile::new_in(parent)
            .map_err(|e| format!("创建 Bettbox 凭据临时文件失败：{e}"))?;
        tmp.write_all(&bytes)
            .map_err(|e| format!("写入 Bettbox 凭据临时文件失败：{e}"))?;
        tmp.as_file()
            .sync_all()
            .map_err(|e| format!("同步 Bettbox 凭据文件落盘失败：{e}"))?;
        tmp.persist(&self.path)
            .map_err(|e| format!("原子保存 Bettbox 凭据失败：{}", e.error))?;
        Ok(())
    }

    /// 返回守护数据目录路径（用于定位备份覆写脚本）。
    pub fn data_dir(&self) -> &Path {
        self.path.parent().unwrap_or_else(|| Path::new("."))
    }

    /// 读取覆写脚本同步元数据：`(槽位变更未导出标记, 上次导出的模板版本号)`。
    pub fn script_sync_meta(&self) -> (bool, String) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (
            st.slots_dirty_since_export,
            st.last_exported_template_ver.clone(),
        )
    }

    /// 记录已完成最新模板覆写脚本导出，清除待同步脏标记并持久化模板版本号。
    pub fn mark_override_script_exported(&self, template_ver: &str) -> Result<(), String> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.slots_dirty_since_export = false;
        st.last_exported_template_ver = template_ver.trim().to_string();
        self.persist_locked(&st)
    }

    /// 是否已加密保存自定义控制密码。
    pub fn has_custom_secret(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        !st.secret_enc.trim().is_empty()
    }

    /// 解密并读取当前自定义连接器覆盖项。
    pub fn get_override(&self) -> CustomControllerOverride {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        CustomControllerOverride {
            controller_url: decrypt_field(&st.controller_url_enc),
            secret: decrypt_field(&st.secret_enc),
        }
    }

    /// 校验、加密并原子持久化用户提交的外部控制地址与控制密码。
    pub fn save(
        &self,
        controller_url: Option<String>,
        secret: Option<String>,
        clear_secret: bool,
    ) -> Result<String, String> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());

        if let Some(raw_url) = controller_url {
            let trimmed = raw_url.trim();
            if trimmed.is_empty() {
                st.controller_url_enc.clear();
            } else {
                let normalized = normalize_user_controller_input(trimmed).ok_or_else(|| {
                    "外部控制地址仅允许本机回环地址或端口号（例如 9090 或 127.0.0.1:9090）"
                        .to_string()
                })?;
                st.controller_url_enc = encrypt_field(&normalized)?;
            }
        }

        if clear_secret {
            st.secret_enc.clear();
        } else if let Some(raw_sec) = secret {
            let trimmed = raw_sec.trim();
            if !trimmed.is_empty() {
                st.secret_enc = encrypt_field(trimmed)?;
            }
        }

        self.persist_locked(&st)?;

        let url_desc =
            decrypt_field(&st.controller_url_enc).unwrap_or_else(|| "自动发现本机端口".to_string());
        let sec_desc = if st.secret_enc.is_empty() {
            "未设置自定义密码"
        } else {
            "控制密码已通过 DPAPI 加密保存"
        };
        Ok(format!("Bettbox 连接器已更新（{url_desc} · {sec_desc}）"))
    }

    /// 返回按 `A`~`E` 排序的 5 个链式落地槽位公开状态（密码仅暴露 `has_password` 布尔标志）。
    pub fn public_landing_slots(&self) -> Vec<LandingSlotPublic> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let defaults = default_landing_slots_secret();
        defaults
            .into_iter()
            .map(|def| {
                if let Some(saved) = st
                    .landing_slots
                    .iter()
                    .find(|s| s.slot.eq_ignore_ascii_case(&def.slot))
                {
                    LandingSlotPublic {
                        slot: def.slot.clone(),
                        group: landing_group_for_slot(&def.slot),
                        name: if saved.name.trim().is_empty() {
                            def.name
                        } else {
                            saved.name.clone()
                        },
                        enabled: saved.enabled,
                        server: saved.server.clone(),
                        port: if saved.port == 0 { 443 } else { saved.port },
                        username: saved.username.clone(),
                        has_password: !saved.password_enc.trim().is_empty(),
                        udp: saved.udp,
                    }
                } else {
                    def.to_public()
                }
            })
            .collect()
    }

    /// 解密并返回按 `A`~`E` 排序的 5 个完整落地槽位配置（仅用于本地生成 Bettbox 覆写脚本）。
    pub fn secret_landing_slots(&self) -> Vec<LandingSlotSecret> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let defaults = default_landing_slots_secret();
        defaults
            .into_iter()
            .map(|def| {
                if let Some(saved) = st
                    .landing_slots
                    .iter()
                    .find(|s| s.slot.eq_ignore_ascii_case(&def.slot))
                {
                    LandingSlotSecret {
                        slot: def.slot.clone(),
                        group: landing_group_for_slot(&def.slot),
                        name: if saved.name.trim().is_empty() {
                            def.name
                        } else {
                            saved.name.clone()
                        },
                        enabled: saved.enabled,
                        server: saved.server.clone(),
                        port: if saved.port == 0 { 443 } else { saved.port },
                        username: saved.username.clone(),
                        password: decrypt_landing_password(&saved.password_enc).unwrap_or_default(),
                        udp: saved.udp,
                    }
                } else {
                    def
                }
            })
            .collect()
    }

    /// 校验、加密密码并原子保存单个链式落地槽位（A~E）。
    pub fn save_landing_slot(&self, input: LandingSlotInput) -> Result<String, String> {
        let code = input.slot.trim().to_ascii_uppercase();
        if !LANDING_SLOT_CODES.contains(&code.as_str()) {
            return Err(format!(
                "无效的落地槽位代号「{}」（仅支持 A~E）",
                input.slot
            ));
        }
        let name = if input.name.trim().is_empty() {
            format!("落地{code}")
        } else {
            input.name.trim().to_string()
        };
        let server = input.server.trim().to_string();
        let username = input.username.clone();
        let port = input.port;

        if input.enabled {
            if server.is_empty()
                || server == "127.0.0.1"
                || server.eq_ignore_ascii_case("localhost")
            {
                return Err(format!(
                    "启用槽位 {code} 时，落地服务器地址不能为空且不能为 127.0.0.1 / localhost"
                ));
            }
            if port == 0 {
                return Err(format!("启用槽位 {code} 时，端口号必须在 1~65535 之间"));
            }
            if username.eq_ignore_ascii_case("REPLACE_ME") {
                return Err(format!("启用槽位 {code} 时，请替换占位用户名 REPLACE_ME"));
            }
        }

        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if input.enabled {
            for other in &st.landing_slots {
                if !other.slot.eq_ignore_ascii_case(&code)
                    && other.enabled
                    && other.name.trim() == name
                {
                    return Err(format!(
                        "落地节点名称「{name}」与已启用的槽位 {} 重复，请使用不同名称",
                        other.slot
                    ));
                }
            }
        }

        let existing_pwd_enc = st
            .landing_slots
            .iter()
            .find(|s| s.slot.eq_ignore_ascii_case(&code))
            .map(|s| s.password_enc.clone())
            .unwrap_or_default();

        let next_pwd_enc = if input.clear_password {
            String::new()
        } else if let Some(raw_pwd) = input.password {
            let trimmed = raw_pwd.as_str();
            if trimmed.is_empty() {
                existing_pwd_enc
            } else {
                encrypt_landing_password(trimmed)?
            }
        } else {
            existing_pwd_enc
        };

        let next_record = StoredLandingSlot {
            slot: code.clone(),
            name: name.clone(),
            enabled: input.enabled,
            server: server.clone(),
            port: if port == 0 { 443 } else { port },
            username,
            password_enc: next_pwd_enc,
            udp: input.udp,
        };

        if let Some(existing) = st
            .landing_slots
            .iter_mut()
            .find(|s| s.slot.eq_ignore_ascii_case(&code))
        {
            *existing = next_record;
        } else {
            st.landing_slots.push(next_record);
        }
        st.landing_slots_managed = true;
        st.slots_dirty_since_export = true;

        self.persist_locked(&st)?;

        let status_label = if input.enabled {
            "已启用"
        } else {
            "已停用"
        };
        Ok(format!(
            "已保存链式落地槽位 {code}（{name} · {status_label}），密码已通过 DPAPI 加密"
        ))
    }

    /// 是否已经由用户在 ClaudeGuard 内保存过或初始化过落地槽位。
    pub fn is_landing_slots_managed(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.landing_slots_managed
            || st.landing_slots.iter().any(|s| {
                s.enabled && !cg_platform::bettbox_win::is_placeholder_landing_server(&s.server)
            })
    }

    /// 将从 Bettbox 活跃覆写脚本回读的 5 槽位配置批量 DPAPI 加密并原子写入 `bettbox.json`。
    ///
    /// - `only_if_unmanaged == true`：首次启动自动回读使用；若用户已在 ClaudeGuard 修改保存过则绝不覆盖；
    /// - `only_if_unmanaged == false`：用户主动点击「从 Bettbox 读取」时强制覆盖同步。
    pub fn replace_imported_landing_slots(
        &self,
        imported: &[LandingSlotSecret],
        only_if_unmanaged: bool,
    ) -> Result<Option<usize>, String> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let already_managed = st.landing_slots_managed
            || st.landing_slots.iter().any(|s| {
                s.enabled && !cg_platform::bettbox_win::is_placeholder_landing_server(&s.server)
            });
        if only_if_unmanaged && already_managed {
            return Ok(None);
        }

        let mut records = Vec::with_capacity(LANDING_SLOT_CODES.len());
        let mut active_count = 0usize;
        for code in LANDING_SLOT_CODES {
            if let Some(src) = imported
                .iter()
                .find(|s| s.slot.trim().eq_ignore_ascii_case(code))
            {
                let is_active = src.enabled
                    && !cg_platform::bettbox_win::is_placeholder_landing_server(&src.server)
                    && src.port > 0;
                let pwd_enc = if is_active && !src.password.trim().is_empty() {
                    encrypt_landing_password(&src.password)?
                } else {
                    String::new()
                };
                if is_active {
                    active_count += 1;
                }
                records.push(StoredLandingSlot {
                    slot: code.to_string(),
                    name: if src.name.trim().is_empty() {
                        format!("落地{code}")
                    } else {
                        src.name.trim().to_string()
                    },
                    enabled: is_active,
                    server: if is_active {
                        src.server.trim().to_string()
                    } else {
                        String::new()
                    },
                    port: if is_active { src.port } else { 443 },
                    username: if is_active {
                        src.username.clone()
                    } else {
                        String::new()
                    },
                    password_enc: pwd_enc,
                    udp: src.udp,
                });
            }
        }

        st.landing_slots = records;
        st.landing_slots_managed = true;
        self.persist_locked(&st)?;
        Ok(Some(active_count))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn landing_credentials_preserve_significant_whitespace() {
        let dir = tempfile::tempdir().unwrap();
        let store = BettboxStore::load(dir.path());
        store
            .save_landing_slot(LandingSlotInput {
                slot: "A".into(),
                name: "residence".into(),
                enabled: true,
                server: "residential.example".into(),
                port: 1080,
                username: " user ".into(),
                password: Some(" pass ".into()),
                clear_password: false,
                udp: false,
            })
            .unwrap();
        let slots = BettboxStore::load(dir.path()).secret_landing_slots();
        assert_eq!(slots[0].username, " user ");
        assert_eq!(slots[0].password, " pass ");
        let disk = fs::read_to_string(dir.path().join(BETTBOX_STORE_FILE)).unwrap();
        assert!(!disk.contains(" pass "));
    }

    #[test]
    fn bettbox_store_dpapi_roundtrip_and_loopback_validation() {
        let dir = tempfile::tempdir().unwrap();
        let store = BettboxStore::load(dir.path());
        assert!(!store.has_custom_secret());

        assert!(
            store
                .save(Some("198.51.100.20:9090".into()), Some("sec".into()), false)
                .is_err(),
            "remote controller IP must be rejected"
        );

        let summary = store
            .save(Some("9093".into()), Some("my-secret-888".into()), false)
            .expect("save loopback port + secret");
        assert!(summary.contains("127.0.0.1:9093"));
        assert!(store.has_custom_secret());

        let raw_on_disk = fs::read_to_string(dir.path().join(BETTBOX_STORE_FILE)).unwrap();
        assert!(
            !raw_on_disk.contains("my-secret-888"),
            "plaintext secret must never hit disk"
        );

        let reloaded = BettboxStore::load(dir.path());
        let ov = reloaded.get_override();
        assert_eq!(ov.controller_url.as_deref(), Some("http://127.0.0.1:9093"));
        assert_eq!(ov.secret.as_deref(), Some("my-secret-888"));

        // Clear secret while keeping URL
        reloaded.save(None, None, true).expect("clear secret");
        assert!(!reloaded.has_custom_secret());
        assert_eq!(
            reloaded.get_override().controller_url.as_deref(),
            Some("http://127.0.0.1:9093")
        );

        assert!(
            reloaded
                .save_landing_slot(LandingSlotInput {
                    slot: "A".into(),
                    name: "无效占位".into(),
                    enabled: true,
                    server: "127.0.0.1".into(),
                    port: 443,
                    username: "u".into(),
                    password: Some("p".into()),
                    clear_password: false,
                    udp: true,
                })
                .is_err(),
            "enabled slot must reject loopback placeholder 127.0.0.1"
        );

        let slot_msg = reloaded
            .save_landing_slot(LandingSlotInput {
                slot: "a".into(),
                name: "美国住宅-A".into(),
                enabled: true,
                server: "198.51.100.11".into(),
                port: 9868,
                username: "demo-user".into(),
                password: Some("super-secret-pwd".into()),
                clear_password: false,
                udp: true,
            })
            .expect("save slot A");
        assert!(slot_msg.contains("槽位 A"));

        let disk_after = fs::read_to_string(dir.path().join(BETTBOX_STORE_FILE)).unwrap();
        assert!(!disk_after.contains("super-secret-pwd"));

        let pub_slots = reloaded.public_landing_slots();
        assert_eq!(pub_slots.len(), 5);
        assert_eq!(pub_slots[0].name, "美国住宅-A");
        assert!(pub_slots[0].has_password);
        assert!(pub_slots[0].is_active_configured());
        assert!(!pub_slots[2].is_active_configured());

        reloaded
            .save_landing_slot(LandingSlotInput {
                slot: "A".into(),
                name: "美国住宅-A-重命名".into(),
                enabled: true,
                server: "198.51.100.11".into(),
                port: 9868,
                username: "demo-user".into(),
                password: None,
                clear_password: false,
                udp: false,
            })
            .expect("update slot A keeping password");
        let sec_slots = BettboxStore::load(dir.path()).secret_landing_slots();
        assert_eq!(sec_slots[0].password, "super-secret-pwd");
        assert!(!sec_slots[0].udp);

        // 验证防误覆写保护：用户已保存过槽位后，only_if_unmanaged=true 不会覆盖，而 false（手动同步）允许覆盖
        let persisted = BettboxStore::load(dir.path());
        assert!(persisted.is_landing_slots_managed());
        let imported = vec![LandingSlotSecret {
            slot: "A".into(),
            group: "链式落地A".into(),
            name: "Bettbox导入-A".into(),
            enabled: true,
            server: "203.0.113.88".into(),
            port: 9999,
            username: "imp_u".into(),
            password: "imp_secret_pwd".into(),
            udp: true,
        }];
        let skipped = persisted
            .replace_imported_landing_slots(&imported, true)
            .expect("unmanaged guard");
        assert_eq!(skipped, None);
        assert_eq!(
            persisted.public_landing_slots()[0].name,
            "美国住宅-A-重命名"
        );

        let forced = persisted
            .replace_imported_landing_slots(&imported, false)
            .expect("force import");
        assert_eq!(forced, Some(1));
        assert_eq!(persisted.public_landing_slots()[0].name, "Bettbox导入-A");
        assert_eq!(
            persisted.secret_landing_slots()[0].password,
            "imp_secret_pwd"
        );
    }
}
