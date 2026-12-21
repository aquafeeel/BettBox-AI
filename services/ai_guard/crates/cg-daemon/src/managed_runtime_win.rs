//! Native owner of the guarded proxy process, encrypted journal and WFP policy.
use crate::managed_config::{CoreProof, MachineIntent, ManagedDriver, ManagedRecord};
use cg_platform::{
    crypto_win::{self, DpapiScope},
    managed_egress_win, managed_isolation_win, managed_listener_win,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::os::windows::{io::AsRawHandle, process::CommandExt};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};
use windows::{
    core::PCWSTR,
    Win32::{
        Foundation::{CloseHandle, HANDLE},
        System::JobObjects::*,
    },
};
use winreg::{enums::*, RegKey};

const RECORD_FILE: &str = "managed-config.dpapi";
const REGISTRY_KEY: &str = r"SOFTWARE\BettBoxAI\Guard";
const CORE_NAME: &str = "BettBoxAIGuardedCore.exe";
const MAX_RECORD: usize = 1024 * 1024;
const MAX_CORE: usize = 256 * 1024 * 1024;
const CORE_HASH: &str = env!("BETTBOX_AI_MANAGED_CORE_SHA256");
const RESOURCE_HASHES: &str = env!("BETTBOX_AI_MANAGED_RESOURCES_JSON");

fn error() -> String {
    "Native managed protection operation failed".into()
}
fn hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn machine_enrolled() -> Result<bool, String> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    match hklm.open_subkey_with_flags(REGISTRY_KEY, KEY_READ | KEY_WOW64_64KEY) {
        Ok(key) => key
            .get_value::<u32, _>("Enrolled")
            .map(|v| v == 1)
            .map_err(|_| error()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(error()),
    }
}

fn machine_allows_recovery(record: &ManagedRecord) -> bool {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(REGISTRY_KEY, KEY_READ | KEY_WOW64_64KEY)
        .and_then(|k| k.get_value::<String, _>("State"))
        .ok()
        .and_then(|value| serde_json::from_str::<MachineIntent>(&value).ok())
        .is_some_and(|intent| intent.allows_recovery(record))
}

fn secure_directory(path: &Path) -> Result<(), String> {
    if crate::journal::has_reparse_point_in_chain(path) {
        return Err(error());
    }
    std::fs::create_dir_all(path).map_err(|_| error())?;
    if crate::journal::has_reparse_point_in_chain(path) {
        return Err(error());
    }
    crate::journal::apply_protected_system_admin_dacl(path).map_err(|_| error())
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if crate::journal::has_reparse_point_in_chain(path) {
        return Err(error());
    }
    let parent = path.parent().ok_or_else(error)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(|_| error())?;
    temp.write_all(bytes).map_err(|_| error())?;
    temp.as_file().sync_all().map_err(|_| error())?;
    temp.persist(path).map_err(|_| error())?;
    if std::fs::read(path).map_err(|_| error())? != bytes {
        return Err(error());
    }
    Ok(())
}

pub struct NativeManagedDriver {
    directory: PathBuf,
    runtime: PathBuf,
    source_core: PathBuf,
    started: Instant,
    core: Option<OwnedCore>,
}

impl NativeManagedDriver {
    pub fn open(data_dir: &Path) -> Result<(Self, Option<ManagedRecord>, String), String> {
        let directory = data_dir.join("managed");
        let record_path = directory.join(RECORD_FILE);
        let enrolled = machine_enrolled()?;
        let mut record = None;
        if record_path.exists() {
            if crate::journal::has_reparse_point_in_chain(&record_path) {
                return Err(error());
            }
            let encrypted = std::fs::read(&record_path).map_err(|_| error())?;
            if encrypted.len() > crypto_win::MAX_SECRET_BYTES * 2 {
                return Err(error());
            }
            let compressed = crypto_win::unprotect_bytes(&encrypted).map_err(|_| error())?;
            let mut plain = Vec::new();
            flate2::read::ZlibDecoder::new(compressed.as_slice())
                .take((MAX_RECORD + 1) as u64)
                .read_to_end(&mut plain)
                .map_err(|_| error())?;
            if plain.len() > MAX_RECORD {
                return Err(error());
            }
            let mut loaded: ManagedRecord = serde_json::from_slice(&plain).map_err(|_| error())?;
            // An interrupted write or cancellation in the independent machine
            // marker takes precedence over an older committed file.
            loaded.recover_automatically &= machine_allows_recovery(&loaded);
            record = Some(loaded);
        } else if enrolled {
            return Err(
                "Managed journal is missing. Existing network protection is retained".into(),
            );
        }
        let source_core = std::env::current_exe()
            .map_err(|_| error())?
            .parent()
            .ok_or_else(error)?
            .join(CORE_NAME);
        let runtime = directory.join("runtime");
        let boot = unsafe { windows::Win32::System::Com::CoCreateGuid() }.map_err(|_| error())?;
        let boot_id = format!("{boot:?}");
        Ok((
            Self {
                directory,
                runtime,
                source_core,
                started: Instant::now(),
                core: None,
            },
            record,
            boot_id,
        ))
    }

    fn prepare_core(&self) -> Result<PathBuf, String> {
        if CORE_HASH.len() != 64 || !CORE_HASH.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Managed core build hash is missing".into());
        }
        secure_directory(&self.directory)?;
        secure_directory(&self.runtime)?;
        if crate::journal::has_reparse_point_in_chain(&self.source_core) {
            return Err(error());
        }
        let source = std::fs::File::open(&self.source_core).map_err(|_| error())?;
        if source.metadata().map_err(|_| error())?.len() > MAX_CORE as u64 {
            return Err(error());
        }
        let mut bytes = Vec::new();
        source
            .take((MAX_CORE + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| error())?;
        if bytes.len() > MAX_CORE || hash(&bytes) != CORE_HASH.to_ascii_lowercase() {
            return Err("Managed core does not match this service build".into());
        }
        let destination = self.runtime.join(CORE_NAME);
        if !destination.exists()
            || hash(&std::fs::read(&destination).map_err(|_| error())?)
                != CORE_HASH.to_ascii_lowercase()
        {
            atomic_write(&destination, &bytes)?;
        }
        if crate::journal::has_reparse_point_in_chain(&destination) {
            return Err(error());
        }
        Ok(destination)
    }

    fn prepare_resources(&self, home: &Path) -> Result<(), String> {
        let hashes: std::collections::BTreeMap<String, String> =
            serde_json::from_str(RESOURCE_HASHES).map_err(|_| error())?;
        let names = ["ASN.mmdb", "BundleMRS.7z", "geoip.metadb", "GeoSite.dat"];
        if hashes.len() != names.len() {
            return Err("Managed resource build hashes are missing".into());
        }
        let source_directory = self
            .source_core
            .parent()
            .ok_or_else(error)?
            .join("resources");
        for name in names {
            let expected = hashes.get(name).ok_or_else(error)?;
            if expected.len() != 64 {
                return Err(error());
            }
            let source = source_directory.join(name);
            if crate::journal::has_reparse_point_in_chain(&source) {
                return Err(error());
            }
            let file = std::fs::File::open(source).map_err(|_| error())?;
            let mut bytes = Vec::new();
            file.take(16 * 1024 * 1024 + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| error())?;
            if bytes.len() > 16 * 1024 * 1024 || hash(&bytes) != *expected {
                return Err("Managed resources differ from this service build".into());
            }
            let destination = home.join(name);
            if crate::journal::has_reparse_point_in_chain(&destination) {
                return Err(error());
            }
            if !destination.exists()
                || hash(&std::fs::read(&destination).map_err(|_| error())?) != *expected
            {
                atomic_write(&destination, &bytes)?;
            }
        }
        Ok(())
    }

    fn call(&mut self, method: &str, data: Value) -> Result<Value, String> {
        let result = self.core.as_mut().ok_or_else(error)?.call(method, data);
        if result.is_err() {
            let _ = self.stop_core();
        }
        result
    }

    fn verify_core_listener(&mut self) -> Result<(), String> {
        managed_listener_win::verify_reservation(&self.runtime.join(CORE_NAME))
            .map_err(|e| format!("Managed proxy reservation verification failed ({e})"))?;
        let core = self.core.as_mut().ok_or_else(error)?;
        if core.child.try_wait().map_err(|_| error())?.is_some() {
            return Err(error());
        }
        managed_listener_win::verify_owner(core.child.id())
            .map_err(|e| format!("Managed proxy listener verification failed ({e})"))
    }
}

impl ManagedDriver for NativeManagedDriver {
    fn prepare_isolation(&mut self, program: &str) -> Result<(), String> {
        managed_isolation_win::enable_loopback().map_err(|_| error())?;
        crate::managed_launch_win::prepare_program_access(program)
    }
    fn prepare_unenrolled(&mut self) -> Result<(), String> {
        self.prepare_core().map(|_| ())
    }
    fn now_millis(&self) -> u64 {
        self.started.elapsed().as_millis().min(u64::MAX as u128) as u64
    }
    fn validate_programs(&self, programs: &[String]) -> Result<(), String> {
        if cfg!(feature = "lab-acceptance")
            && std::env::var("COMPUTERNAME").as_deref() != Ok("AI-GUARD-PRO")
        {
            return Err(error());
        }
        for value in programs {
            let path = Path::new(value);
            if crate::journal::has_reparse_point_in_chain(path) {
                return Err(error());
            }
            let file = std::fs::File::open(path).map_err(|_| error())?;
            let metadata = file.metadata().map_err(|_| error())?;
            if !metadata.is_file() || metadata.len() < 64 {
                return Err(error());
            }
            let mut magic = [0u8; 2];
            (&file).read_exact(&mut magic).map_err(|_| error())?;
            if magic != *b"MZ" {
                return Err(error());
            }
            let name = path
                .file_name()
                .ok_or_else(error)?
                .to_string_lossy()
                .to_ascii_lowercase();
            if [
                "claudeguard-daemon.exe",
                "claudeguard-cli.exe",
                "bettboxaiguardedcore.exe",
                "bettbox.exe",
                "bettboxcore.exe",
            ]
            .contains(&name.as_str())
            {
                return Err(
                    "The protection service and proxy runtime cannot protect themselves".into(),
                );
            }
        }
        Ok(())
    }
    fn persist(&mut self, record: &ManagedRecord) -> Result<(), String> {
        secure_directory(&self.directory)?;
        let plain = serde_json::to_vec(record).map_err(|_| error())?;
        if plain.len() > MAX_RECORD {
            return Err(error());
        }
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&plain).map_err(|_| error())?;
        let compressed = encoder.finish().map_err(|_| error())?;
        let encrypted =
            crypto_win::protect_bytes(&compressed, DpapiScope::CurrentUser).map_err(|_| error())?;
        atomic_write(&self.directory.join(RECORD_FILE), &encrypted)
    }
    fn set_machine_hold(&mut self, record: &ManagedRecord, held: bool) -> Result<(), String> {
        let (key, _) = RegKey::predef(HKEY_LOCAL_MACHINE)
            .create_subkey_with_flags(REGISTRY_KEY, KEY_WRITE | KEY_WOW64_64KEY)
            .map_err(|_| error())?;
        key.set_value("Enrolled", &1u32).map_err(|_| error())?;
        let state =
            serde_json::to_string(&MachineIntent::new(record, held)).map_err(|_| error())?;
        key.set_value("State", &state).map_err(|_| error())?;
        unsafe {
            windows::Win32::System::Registry::RegFlushKey(windows::Win32::System::Registry::HKEY(
                key.raw_handle() as _,
            ))
        }
        .ok()
        .map_err(|_| error())
    }
    fn hold(&mut self, programs: &[String]) -> Result<(), String> {
        // Attempt both independent holds even if one policy has been damaged.
        // Only a complete readback can later report verified protection.
        let policies = [
            managed_isolation_win::hold()
                .map_err(|e| format!("Managed isolation hold failed ({e})")),
            managed_egress_win::hold(&programs.iter().map(PathBuf::from).collect::<Vec<_>>())
                .map_err(|_| error()),
        ];
        for result in policies {
            result?;
        }
        let core = self.prepare_core()?;
        managed_listener_win::reserve(&core)
            .map_err(|e| format!("Managed proxy reservation failed ({e})"))
    }
    fn verify_policy(&mut self, programs: &[String], held: bool) -> Result<(), String> {
        managed_egress_win::verify(
            &programs.iter().map(PathBuf::from).collect::<Vec<_>>(),
            held,
        )
        .map_err(|_| error())?;
        managed_isolation_win::verify(held)
            .map_err(|e| format!("Managed isolation verification failed ({e})"))?;
        managed_listener_win::verify_reservation(&self.runtime.join(CORE_NAME))
            .map_err(|e| format!("Managed proxy reservation verification failed ({e})"))?;
        if !held {
            self.verify_core_listener()?;
        }
        Ok(())
    }
    fn stop_core(&mut self) -> Result<(), String> {
        if let Some(mut core) = self.core.take() {
            core.stop()
        } else {
            Ok(())
        }
    }
    fn start_core(&mut self, record: &ManagedRecord) -> Result<CoreProof, String> {
        if self.core.is_some() {
            return Err(error());
        }
        let path = self.prepare_core()?;
        managed_listener_win::verify_reservation(&path)
            .map_err(|e| format!("Managed proxy reservation verification failed ({e})"))?;
        let home = self.runtime.join("home");
        secure_directory(&home)?;
        self.prepare_resources(&home)?;
        self.core = Some(OwnedCore::spawn(&path, &self.runtime)?);
        if self.call(
            "initClash",
            json!(json!({"home-dir":home,"version":1}).to_string()),
        )? != true
        {
            return Err(error());
        }
        let params = json!({"candidate":record.request.candidate_json,"digest":record.request.digest,"generation":record.generation,"programs":record.programs});
        let proof: CoreProof =
            serde_json::from_value(self.call("managedApply", json!(params.to_string()))?)
                .map_err(|_| error())?;
        if proof.lab_build != cfg!(feature = "lab-acceptance") {
            let _ = self.stop_core();
            return Err("The core and service build types differ".into());
        }
        self.verify_core_listener()?;
        Ok(proof)
    }
    fn read_core(&mut self) -> Result<CoreProof, String> {
        let proof =
            serde_json::from_value(self.call("managedState", Value::Null)?).map_err(|_| error())?;
        self.verify_core_listener()?;
        Ok(proof)
    }
    fn probe(&mut self) -> Result<String, String> {
        // A failed probe is handled by the coordinator, which holds selected
        // applications and terminates this managed core. Keeping it alive could
        // replay pending application requests when the route later recovers.
        self.verify_core_listener()?;
        let value = self
            .core
            .as_mut()
            .ok_or_else(error)?
            .call("managedProbe", Value::Null)?;
        self.verify_core_listener()?;
        if value.get("lab_build").and_then(Value::as_bool) != Some(cfg!(feature = "lab-acceptance"))
        {
            return Err(error());
        }
        value
            .get("ip")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(error)
    }
    fn commit_core(&mut self) -> Result<CoreProof, String> {
        let proof = serde_json::from_value(self.call("managedCommit", Value::Null)?)
            .map_err(|_| error())?;
        self.verify_core_listener()?;
        Ok(proof)
    }
    fn release(&mut self, programs: &[String]) -> Result<(), String> {
        self.verify_core_listener()?;
        managed_egress_win::release(&programs.iter().map(PathBuf::from).collect::<Vec<_>>())
            .map_err(|_| error())?;
        // The package remains held until the trusted core and path policy are
        // already verified. Any failure returns through the engine's hold path.
        managed_isolation_win::release()
            .map_err(|e| format!("Managed isolation release failed ({e})"))
    }
    fn lab_build(&self) -> bool {
        cfg!(feature = "lab-acceptance")
    }
}

struct Job(HANDLE);
unsafe impl Send for Job {}
impl Drop for Job {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}
impl Job {
    fn create() -> Result<Self, String> {
        let handle = unsafe { CreateJobObjectW(None, PCWSTR::null()) }.map_err(|_| error())?;
        let job = Self(handle);
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                &limits as *const _ as *const _,
                std::mem::size_of_val(&limits) as u32,
            )
        }
        .map_err(|_| error())?;
        Ok(job)
    }
}

struct CoreCommand {
    method: String,
    data: Value,
    reply: mpsc::SyncSender<Result<Value, String>>,
}
struct OwnedCore {
    child: Child,
    job: Option<Job>,
    sender: Option<mpsc::SyncSender<CoreCommand>>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl OwnedCore {
    fn spawn(path: &Path, directory: &Path) -> Result<Self, String> {
        let job = Job::create()?;
        let mut command = Command::new(path);
        command
            .arg("--managed-stdio")
            .current_dir(directory)
            .env_clear()
            .env(
                "SystemRoot",
                std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(0x08000000);
        #[cfg(feature = "lab-acceptance")]
        {
            command.stderr(Stdio::from(
                std::fs::File::create(directory.join("core-lab.log")).map_err(|_| error())?,
            ));
        }
        let mut child = command.spawn().map_err(|_| error())?;
        if unsafe { AssignProcessToJobObject(job.0, HANDLE(child.as_raw_handle())) }.is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error());
        }
        let mut stdin = child.stdin.take().ok_or_else(error)?;
        let mut stdout = child.stdout.take().ok_or_else(error)?;
        let (sender, receiver) = mpsc::sync_channel::<CoreCommand>(1);
        let worker = std::thread::Builder::new()
            .name("managed-core-ipc".into())
            .spawn(move || {
                let mut sequence = 0u64;
                while let Ok(command) = receiver.recv() {
                    sequence = sequence.saturating_add(1);
                    let result = (|| {
                        let id = sequence.to_string();
                        let request = serde_json::to_vec(
                            &json!({"id":id,"method":command.method,"data":command.data}),
                        )
                        .map_err(|_| error())?;
                        if request.len() > 256 * 1024 {
                            return Err(error());
                        }
                        stdin
                            .write_all(&(request.len() as u32).to_le_bytes())
                            .map_err(|_| error())?;
                        stdin.write_all(&request).map_err(|_| error())?;
                        stdin.flush().map_err(|_| error())?;
                        for _ in 0..32 {
                            let mut prefix = [0u8; 4];
                            stdout.read_exact(&mut prefix).map_err(|_| error())?;
                            let length = u32::from_le_bytes(prefix) as usize;
                            if length == 0 || length > 4 * 1024 * 1024 {
                                return Err(error());
                            }
                            let mut data = vec![0; length];
                            stdout.read_exact(&mut data).map_err(|_| error())?;
                            let split = data.iter().position(|b| *b == b'\n').ok_or_else(error)?;
                            let header: Value =
                                serde_json::from_slice(&data[..split]).map_err(|_| error())?;
                            if header.get("id").and_then(Value::as_str) != Some(&id) {
                                continue;
                            }
                            if header.get("method").and_then(Value::as_str) != Some(&command.method)
                            {
                                return Err(error());
                            }
                            if header.get("code").and_then(Value::as_i64) != Some(0) {
                                return Ok(Err(error()));
                            }
                            return serde_json::from_slice(&data[split + 1..])
                                .map(Ok)
                                .map_err(|_| error());
                        }
                        Err(error())
                    })();
                    let failed = result.is_err();
                    let _ = command.reply.try_send(result.and_then(|value| value));
                    if failed {
                        break;
                    }
                }
            })
            .map_err(|_| error())?;
        Ok(Self {
            child,
            job: Some(job),
            sender: Some(sender),
            worker: Some(worker),
        })
    }
    fn call(&mut self, method: &str, data: Value) -> Result<Value, String> {
        if self.child.try_wait().map_err(|_| error())?.is_some() {
            return Err(error());
        }
        let (reply, receiver) = mpsc::sync_channel(1);
        self.sender
            .as_ref()
            .ok_or_else(error)?
            .try_send(CoreCommand {
                method: method.into(),
                data,
                reply,
            })
            .map_err(|_| error())?;
        receiver
            .recv_timeout(Duration::from_secs(6))
            .map_err(|_| error())?
    }
    fn stop(&mut self) -> Result<(), String> {
        self.sender.take();
        self.job.take();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if self.child.try_wait().map_err(|_| error())?.is_some() {
                break;
            }
            if Instant::now() >= deadline {
                return Err(error());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        Ok(())
    }
}
impl Drop for OwnedCore {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
