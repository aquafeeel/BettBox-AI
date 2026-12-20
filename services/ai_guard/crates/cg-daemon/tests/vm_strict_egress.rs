//! Explicit opt-in test for a disposable, privately networked Windows VM.
#![cfg(windows)]

use cg_platform::PlatformDriver;
use std::path::PathBuf;

#[test]
#[ignore = "Installs persistent firewall rules. Disposable VM only, explicit opt-in required."]
fn install_persistent_rules_for_lab_probe() {
    assert_eq!(
        std::env::var("BETTBOX_AI_DISPOSABLE_VM").as_deref(),
        Ok("BettBox-AI-Test-Pro"),
        "refusing live firewall changes without disposable VM opt-in"
    );
    assert_eq!(
        std::env::var("COMPUTERNAME").unwrap_or_default(),
        "AI-GUARD-PRO",
        "unexpected computer name"
    );
    let probe = PathBuf::from(r"C:\BettBox-AI-Test-Pro\Tools\ProtectedProbe.exe");
    assert!(probe.is_file(), "lab curl executable is missing");
    let driver = cg_platform::default_platform_driver();
    assert!(driver.is_elevated().expect("query elevation"));
    let installed = driver
        .firewall()
        .apply_strict_egress(&[probe.clone()], 7890)
        .expect("apply existing product firewall implementation");
    assert!(installed.complete(), "{}", installed.summary());
    let verified = driver
        .firewall()
        .verify_strict_egress(&[probe], 7890)
        .expect("read back persistent rules");
    assert!(verified.complete(), "{}", verified.summary());
    // Intentionally keep rules after this process exits. The orchestrator checks
    // actual traffic afterward and preserves the VM for evidence collection.
}
