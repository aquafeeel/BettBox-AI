//! Deliberately fixed-scope helper for offline VM acceptance only.
fn main() {
    assert_eq!(std::env::var("COMPUTERNAME").as_deref(), Ok("AI-GUARD-PRO"));
    assert_eq!(std::env::var("BETTBOX_AI_OFFLINE_LAB").as_deref(), Ok("1"));
    let paths = [std::path::PathBuf::from(
        r"C:\BettBox-AI-Test-Pro\Tools\ManagedProbe.exe",
    )];
    assert!(paths[0].is_file());
    let action = std::env::args().nth(1).expect("hold or release");
    match action.as_str() {
        "hold" => cg_platform::managed_egress_win::hold(&paths),
        "release" => cg_platform::managed_egress_win::release(&paths),
        "verify-held" => cg_platform::managed_egress_win::verify(&paths, true),
        "verify-active" => cg_platform::managed_egress_win::verify(&paths, false),
        _ => panic!("unsupported action"),
    }
    .expect("WFP policy operation");
    println!("managed WFP {action} verified");
}
