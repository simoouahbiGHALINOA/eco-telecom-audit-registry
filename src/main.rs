use eco_telecom_audit_registry::AuditRegistry;

fn main() {
    let mut registry = AuditRegistry::new();
    registry
        .append(1_800_000_000, "provisioning", "circuit-created: C-104")
        .expect("append event");
    registry
        .append(1_800_000_030, "assurance", "alarm-cleared: C-104")
        .expect("append event");
    match registry.verify() {
        Ok(()) => println!(
            "Verified {} telecommunications audit records.",
            registry.records().len()
        ),
        Err(error) => {
            eprintln!("audit verification failed: {error}");
            std::process::exit(1);
        }
    }
}
