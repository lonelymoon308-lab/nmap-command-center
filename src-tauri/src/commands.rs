use crate::{build_nmap_args, ActiveScan, ScanOutput, ScanState};
use serde::Serialize;
use std::io::{BufRead, BufReader, Read};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tauri::{AppHandle, Emitter, State};

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct ScanProgress {
    scan_id: String,
    message: String,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct ScanComplete {
    scan_id: String,
    output: ScanOutput,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct ScanFailure {
    scan_id: String,
    error: String,
}

#[tauri::command]
pub fn start_scan(
    app: AppHandle,
    state: State<'_, ScanState>,
    scan_id: String,
    target: String,
    scope: Vec<String>,
    profile: String,
    custom_ports: String,
    authorized: bool,
) -> Result<(), String> {
    if scan_id.is_empty() || scan_id.len() > 80 {
        return Err("Invalid scan identifier".into());
    }
    let args = build_nmap_args(&target, &scope, &profile, &custom_ports, authorized)?;
    let mut active = state
        .active
        .lock()
        .map_err(|_| "Scan state is unavailable".to_string())?;
    if active.is_some() {
        return Err("Another scan is already running".into());
    }

    let mut child = Command::new("nmap")
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| {
            format!("Could not start Nmap. Install Nmap and make sure it is on PATH. {error}")
        })?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Could not read Nmap output".to_string())?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "Could not read Nmap status".to_string())?;
    let child = Arc::new(Mutex::new(child));
    let cancelled = Arc::new(AtomicBool::new(false));
    let active_scans = Arc::clone(&state.active);
    *active = Some(ActiveScan {
        id: scan_id.clone(),
        child: Arc::clone(&child),
        cancelled: Arc::clone(&cancelled),
    });
    drop(active);

    let command = format!("nmap {}", args.join(" "));
    let completion_scan_id = scan_id.clone();
    let started_scan_id = scan_id.clone();
    let worker_app = app.clone();
    thread::spawn(move || {
        let output_thread = thread::spawn(move || {
            let mut reader = stdout;
            let mut output = Vec::new();
            reader
                .read_to_end(&mut output)
                .map(|_| output)
                .map_err(|error| format!("Failed reading Nmap output: {error}"))
        });

        let progress_app = worker_app.clone();
        let progress_scan_id = scan_id.clone();
        let stderr_thread = thread::spawn(move || {
            let reader = BufReader::new(stderr);
            let mut recent = Vec::new();
            for line in reader.lines() {
                match line {
                    Ok(line) => {
                        let message = line.trim().to_string();
                        if message.is_empty() {
                            continue;
                        }
                        recent.push(message.clone());
                        if recent.len() > 20 {
                            recent.remove(0);
                        }
                        let _ = progress_app.emit(
                            "nmap-progress",
                            ScanProgress {
                                scan_id: progress_scan_id.clone(),
                                message,
                            },
                        );
                    }
                    Err(error) => {
                        recent.push(format!("Failed reading Nmap status: {error}"));
                        break;
                    }
                }
            }
            recent
        });

        let status_result = loop {
            let status = match child.lock() {
                Ok(mut child) => child.try_wait(),
                Err(_) => break Err("Nmap process state is unavailable".to_string()),
            };
            match status {
                Ok(Some(status)) => break Ok(status),
                Ok(None) => thread::sleep(Duration::from_millis(100)),
                Err(error) => break Err(format!("Could not wait for Nmap: {error}")),
            }
        };
        let output_result = output_thread
            .join()
            .map_err(|_| "Nmap output reader stopped unexpectedly".to_string())
            .and_then(|result| result);
        let recent_errors = stderr_thread
            .join()
            .unwrap_or_else(|_| vec!["Nmap status reader stopped unexpectedly".into()]);

        if let Ok(mut active) = active_scans.lock() {
            if active.as_ref().is_some_and(|scan| scan.id == scan_id) {
                *active = None;
            }
        }

        let cancelled = cancelled.load(Ordering::SeqCst);
        let outcome = if cancelled {
            Err("Scan cancelled".to_string())
        } else {
            match (status_result, output_result) {
                (Ok(_), Err(error)) => Err(error),
                (Ok(status), Ok(bytes)) if status.success() => match String::from_utf8(bytes) {
                    Ok(xml) if xml.trim_start().starts_with("<?xml") => {
                        Ok(ScanOutput { xml, command })
                    }
                    Ok(_) => Err("Nmap did not return valid XML output".into()),
                    Err(_) => Err("Nmap returned output that was not valid UTF-8".into()),
                },
                (Ok(status), Ok(_)) => {
                    let details = recent_errors
                        .iter()
                        .rev()
                        .take(5)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("\n");
                    if details.is_empty() {
                        Err(format!("Nmap exited with status {status}"))
                    } else {
                        Err(details)
                    }
                }
                (Err(error), _) => Err(error),
            }
        };

        match outcome {
            Ok(output) => {
                let _ = worker_app.emit(
                    "nmap-complete",
                    ScanComplete {
                        scan_id: completion_scan_id,
                        output,
                    },
                );
            }
            Err(error) => {
                let _ = worker_app.emit(
                    "nmap-error",
                    ScanFailure {
                        scan_id: completion_scan_id,
                        error,
                    },
                );
            }
        }
    });

    let _ = app.emit(
        "nmap-progress",
        ScanProgress {
            scan_id: started_scan_id,
            message: format!("Nmap started · {}", target),
        },
    );
    Ok(())
}

#[tauri::command]
pub fn cancel_scan(state: State<'_, ScanState>, scan_id: String) -> Result<(), String> {
    let active = state
        .active
        .lock()
        .map_err(|_| "Scan state is unavailable".to_string())?;
    let scan = active
        .as_ref()
        .filter(|scan| scan.id == scan_id)
        .ok_or_else(|| "This scan is no longer active".to_string())?;
    scan.cancelled.store(true, Ordering::SeqCst);
    let child = Arc::clone(&scan.child);
    let result = child
        .lock()
        .map_err(|_| "Nmap process state is unavailable".to_string())?
        .kill()
        .map_err(|error| format!("Could not stop Nmap: {error}"));
    result
}
