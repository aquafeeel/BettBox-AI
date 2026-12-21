//! Read-only evidence helper for service-owned AppContainer policy in the lab.
//! The product installer does not ship this executable.

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(20);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var("COMPUTERNAME").as_deref() != Ok("AI-GUARD-PRO")
        || std::env::var("BETTBOX_AI_OFFLINE_LAB").as_deref() != Ok("1")
    {
        return Err("This read-only policy check requires the disposable protected guest".into());
    }
    let args: Vec<String> = std::env::args().collect();
    let held = match args.as_slice() {
        [_, mode] if mode == "held" => true,
        [_, mode] if mode == "active" => false,
        _ => return Err("Expected the fixed held or active policy check".into()),
    };
    let identity = cg_platform::managed_isolation_win::identity()?;
    cg_platform::managed_isolation_win::verify(held)?;
    println!(
        "{}",
        serde_json::json!({
            "profile_name": identity.profile_name,
            "package_sid": identity.package_sid,
            "held": held,
            "readback_verified": true,
            "service_owned_policy": true,
            "production_ready": false,
        })
    );
    Ok(())
}
