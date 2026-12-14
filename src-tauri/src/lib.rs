use serde::Serialize;
use std::net::Ipv4Addr;
use std::process::Child;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

mod commands;

const MAX_TARGET_ADDRESSES: u32 = 256;
const MAX_SCOPE_ADDRESSES: u64 = 4096;
const MAX_CUSTOM_PORTS: usize = 1000;
const MAX_PORT: u16 = u16::MAX;
const ALLOWED_NETWORKS: [&str; 4] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
];

#[derive(Serialize, Clone)]
pub struct ScanOutput {
    pub xml: String,
    pub command: String,
}

#[derive(Default)]
pub struct ScanState {
    pub active: Arc<Mutex<Option<ActiveScan>>>,
}

pub struct ActiveScan {
    pub id: String,
    pub child: Arc<Mutex<Child>>,
    pub cancelled: Arc<AtomicBool>,
}

#[derive(Debug, PartialEq)]
struct Ipv4Range {
    start: u32,
    end: u32,
}

fn parse_range(value: &str) -> Result<Ipv4Range, String> {
    let (address, prefix) = match value.split_once('/') {
        Some((address, prefix)) => {
            let prefix: u32 = prefix
                .parse()
                .map_err(|_| "Invalid CIDR prefix".to_string())?;
            if prefix > 32 {
                return Err("CIDR prefix must be between 0 and 32".into());
            }
            (address, prefix)
        }
        None => (value, 32),
    };
    let ip: Ipv4Addr = address
        .parse()
        .map_err(|_| "Enter a valid IPv4 address or IPv4 CIDR".to_string())?;
    let ip = u32::from(ip);
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let start = ip & mask;
    let end = start | !mask;
    Ok(Ipv4Range { start, end })
}

fn validate_scope(target: &str, scope: &[String]) -> Result<(), String> {
    let requested = parse_range(target)?;
    if !is_allowed_range(&requested) {
        return Err("Targets must be within RFC1918 private or loopback IPv4 ranges".into());
    }
    if u64::from(requested.end) - u64::from(requested.start) + 1 > u64::from(MAX_TARGET_ADDRESSES) {
        return Err(format!(
            "A scan target may contain at most {MAX_TARGET_ADDRESSES} IPv4 addresses"
        ));
    }
    if scope.is_empty() {
        return Err("Add an authorized target range to this project before scanning".into());
    }
    for entry in scope {
        let allowed = parse_range(entry)?;
        if !is_allowed_range(&allowed) {
            return Err(format!(
                "Project scope '{entry}' must be within RFC1918 private or loopback IPv4 ranges"
            ));
        }
        if u64::from(allowed.end) - u64::from(allowed.start) + 1 > MAX_SCOPE_ADDRESSES {
            return Err(format!(
                "A project scope entry may contain at most {MAX_SCOPE_ADDRESSES} IPv4 addresses"
            ));
        }
        if requested.start >= allowed.start && requested.end <= allowed.end {
            return Ok(());
        }
    }
    Err("Target is outside this project's authorized scope".into())
}

fn is_allowed_range(range: &Ipv4Range) -> bool {
    ALLOWED_NETWORKS.iter().any(|network| {
        parse_range(network)
            .map(|allowed| range.start >= allowed.start && range.end <= allowed.end)
            .unwrap_or(false)
    })
}

fn validate_ports(ports: &str) -> Result<String, String> {
    let mut parsed = std::collections::BTreeSet::new();
    for raw in ports.split(',') {
        let token = raw.trim();
        if token.is_empty() {
            return Err("Port list contains an empty entry".into());
        }
        let (start, end) = match token.split_once('-') {
            Some((start, end)) => {
                let start = parse_port(start, token)?;
                let end = parse_port(end, token)?;
                if end < start {
                    return Err(format!("Invalid TCP port range: {token}"));
                }
                (start, end)
            }
            None => {
                let port = parse_port(token, token)?;
                (port, port)
            }
        };
        if usize::from(end - start) + 1 > MAX_CUSTOM_PORTS {
            return Err(format!(
                "A custom port range may contain at most {MAX_CUSTOM_PORTS} ports"
            ));
        }
        for port in start..=end {
            parsed.insert(port);
            if parsed.len() > MAX_CUSTOM_PORTS {
                return Err(format!(
                    "Choose at most {MAX_CUSTOM_PORTS} unique TCP ports"
                ));
            }
        }
    }
    if parsed.is_empty() {
        return Err(format!(
            "Choose between 1 and {MAX_CUSTOM_PORTS} unique TCP ports"
        ));
    }
    Ok(parsed
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(","))
}

fn parse_port(value: &str, token: &str) -> Result<u16, String> {
    let port: u16 = value
        .trim()
        .parse()
        .map_err(|_| format!("Invalid TCP port or range: {token}"))?;
    if port == 0 || port > MAX_PORT {
        return Err(format!("TCP ports must be between 1 and {MAX_PORT}"));
    }
    Ok(port)
}

pub fn build_nmap_args(
    target: &str,
    scope: &[String],
    profile: &str,
    custom_ports: &str,
    authorized: bool,
) -> Result<Vec<String>, String> {
    if !authorized {
        return Err("Confirm that you are authorized to scan this project's scope".into());
    }
    validate_scope(target, scope)?;

    let mut args = vec![
        "-sT".into(),
        "-sV".into(),
        "--version-light".into(),
        "-n".into(),
        "-T3".into(),
        "--open".into(),
        "--max-retries".into(),
        "2".into(),
        "--host-timeout".into(),
        "120s".into(),
        "--stats-every".into(),
        "2s".into(),
        "--reason".into(),
        "-oX".into(),
        "-".into(),
    ];
    match profile {
        "quick" => args.extend(["--top-ports".into(), "100".into()]),
        "common" => args.extend([
            "-p".into(),
            "21,22,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080".into(),
        ]),
        "web" => args.extend([
            "-p".into(),
            "80,443,3000,5000,8000,8080,8443,8888,9000,9443".into(),
        ]),
        "top1000" => args.extend(["--top-ports".into(), "1000".into()]),
        "custom" => args.extend(["-p".into(), validate_ports(custom_ports)?]),
        _ => return Err("Unknown scan profile".into()),
    }
    args.push(target.to_string());
    Ok(args)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(ScanState::default())
        .invoke_handler(tauri::generate_handler![
            commands::start_scan,
            commands::cancel_scan
        ])
        .run(tauri::generate_context!())
        .expect("error while running Nmap Command Center");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_without_authorization_confirmation() {
        let result = build_nmap_args(
            "192.168.1.5",
            &["192.168.1.0/24".into()],
            "quick",
            "",
            false,
        );
        assert!(result.unwrap_err().contains("Confirm"));
    }

    #[test]
    fn refuses_target_outside_project_scope() {
        let result = build_nmap_args("192.168.2.5", &["192.168.1.0/24".into()], "quick", "", true);
        assert!(result.unwrap_err().contains("outside"));
    }

    #[test]
    fn accepts_target_contained_in_project_scope() {
        let args =
            build_nmap_args("192.168.1.5", &["192.168.1.0/24".into()], "quick", "", true).unwrap();
        assert_eq!(args.last().unwrap(), "192.168.1.5");
        assert!(args.contains(&"--top-ports".into()));
    }

    #[test]
    fn rejects_large_networks_and_invalid_ports() {
        assert!(validate_scope("10.0.0.0/16", &["10.0.0.0/16".into()]).is_err());
        assert!(validate_scope("10.0.0.0/24", &["0.0.0.0/0".into()]).is_err());
        assert!(validate_scope("8.8.8.8", &["8.8.8.8".into()]).is_err());
        assert!(validate_ports("80,70000").is_err());
        assert!(validate_ports("1-100").is_ok());
        assert!(validate_ports("1-2000").is_err());
        assert!(validate_ports("80,,443").is_err());
        assert!(validate_ports("90-80").is_err());
    }

    #[test]
    fn allows_large_project_scopes_but_caps_the_requested_scan() {
        assert!(validate_scope("10.0.8.0/24", &["10.0.0.0/20".into()]).is_ok());
        assert!(validate_scope("10.0.0.0/23", &["10.0.0.0/20".into()]).is_err());
        assert!(validate_scope("127.0.0.1", &["127.0.0.1".into()]).is_ok());
    }

    #[test]
    fn supports_bounded_custom_ranges_and_controlled_profiles() {
        assert_eq!(
            validate_ports("80,443,8000-8002").unwrap(),
            "80,443,8000,8001,8002"
        );
        let web =
            build_nmap_args("192.168.1.10", &["192.168.1.0/24".into()], "web", "", true).unwrap();
        assert!(web
            .windows(2)
            .any(|pair| pair == ["-p", "80,443,3000,5000,8000,8080,8443,8888,9000,9443"]));
        let top = build_nmap_args(
            "192.168.1.10",
            &["192.168.1.0/24".into()],
            "top1000",
            "",
            true,
        )
        .unwrap();
        assert!(top.windows(2).any(|pair| pair == ["--top-ports", "1000"]));
    }
}
