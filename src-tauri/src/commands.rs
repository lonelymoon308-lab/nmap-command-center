use crate::{build_nmap_args, ScanOutput};
use std::process::Command;

#[tauri::command]
pub fn run_scan(
    target: String,
    scope: Vec<String>,
    profile: String,
    custom_ports: String,
    authorized: bool,
) -> Result<ScanOutput, String> {
    let args = build_nmap_args(&target, &scope, &profile, &custom_ports, authorized)?;
    let output = Command::new("nmap").args(&args).output().map_err(|error| {
        format!("Could not start Nmap. Install Nmap and make sure it is on PATH. {error}")
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(if stderr.trim().is_empty() {
            "Nmap exited with an error".into()
        } else {
            stderr.trim().to_string()
        });
    }

    let xml = String::from_utf8(output.stdout)
        .map_err(|_| "Nmap returned output that was not valid UTF-8".to_string())?;
    if !xml.trim_start().starts_with("<?xml") {
        return Err("Nmap did not return valid XML output".into());
    }

    Ok(ScanOutput {
        xml,
        command: format!("nmap {}", args.join(" ")),
    })
}
