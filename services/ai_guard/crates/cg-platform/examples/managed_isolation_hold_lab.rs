//! Finite diagnostic for the fixed offline guest. Never shipped by the installer.
//! It only installs the same restrictive hold as the service and never releases it.

fn main() {
    if std::env::var("COMPUTERNAME").as_deref() != Ok("AI-GUARD-PRO")
        || std::env::var("BETTBOX_AI_OFFLINE_LAB").as_deref() != Ok("1")
        || std::env::args().skip(1).collect::<Vec<_>>() != ["hold"]
    {
        eprintln!("This finite hold diagnostic requires the disposable protected guest");
        std::process::exit(20);
    }
    if let Err(error) = cg_platform::managed_isolation_win::hold() {
        eprintln!("{error}");
        std::process::exit(20);
    }
    println!("managed_package_hold_verified=true");
}
