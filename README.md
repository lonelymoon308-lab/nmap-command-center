# Nmap Command Center

A retro-styled, cross-platform desktop interface for organizing and running **authorized** Nmap assessments. The UI is built with TypeScript and Vite; the native desktop shell and scope validation are implemented in Rust with Tauri.

> Only scan systems and networks that you own or have explicit authorization to assess. This app restricts targets to RFC1918 private or loopback IPv4 ranges; each project has an explicit scope, and scans outside that scope are rejected by the Rust backend.

## Features

- Retro desktop UI with projects, scope management, profiles, results, and history
- Scope guard: each scan target must fit inside one of the selected project's IPv4 entries
- Quick, common-service, and custom TCP port profiles
- TCP connect scanning with light service-version detection and moderate timing
- Live result table with CSV export
- Scan history saved locally in the browser's app storage
- Cross-platform Tauri desktop target: Linux, Windows, and macOS

## Requirements

- Rust stable toolchain
- Node.js 20.19+ or 22.12+
- Nmap installed and available on `PATH`
- Tauri platform prerequisites:
  - Linux: WebKitGTK 4.1 and the GTK/AppIndicator development libraries required by Tauri
  - Windows: Microsoft C++ Build Tools and WebView2
  - macOS: Xcode Command Line Tools

Install Nmap on Kali/Debian:

```bash
sudo apt update
sudo apt install nmap
```

## Run in development

```bash
npm install
npm run tauri dev
```

Build a native bundle for the current operating system:

```bash
npm run tauri build
```

Packages must be built separately for each target OS. Tauri's supported cross-compilation options depend on the target platform and its native toolchain.

## Use

1. Create a project and add the IPv4 address or CIDR range authorized for that assessment.
2. Select a target that is wholly contained within the project's scope.
3. Choose Quick, Common, or Custom TCP ports.
4. Confirm authorization for the selected target and start the scan.
5. Review the discovered open ports and export the result table as CSV.

The backend accepts only RFC1918 private or loopback IPv4 literals and CIDR ranges. Each project scope entry is capped at 4,096 addresses, each scan target at 256 addresses, and custom port scans at 1,000 unique ports. Public Internet targets are rejected. The app does not expose arbitrary Nmap arguments, NSE scripts, OS detection, UDP scans, or evasion options.

## Development checks

```bash
cd src-tauri
cargo test
cd ..
npm run build
```

## Data and privacy

Project scope and scan history are stored locally in the app's webview storage. Scan output is not uploaded to a service. Nmap must be installed separately; this application invokes the local `nmap` executable.
