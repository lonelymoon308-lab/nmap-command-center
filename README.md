# Nmap Command Center

A retro-styled, cross-platform desktop interface for organizing and running **authorized** Nmap assessments. The UI is built with TypeScript and Vite; the native desktop shell and scope validation are implemented in Rust with Tauri.

> Only scan systems and networks that you own or have explicit authorization to assess. This app restricts targets to RFC1918 private or loopback IPv4 ranges; each project has an explicit scope, and scans outside that scope are rejected by the Rust backend.

## Features

- Phosphor-green CRT desktop UI with a matching application icon
- Projects, explicit scope management, scan profiles, results, history, and reports
- Scope guard: each scan target must fit inside one of the selected project's IPv4 entries
- Quick, common-service, web-service, top-1000, and bounded custom TCP port profiles
- TCP connect scanning with light service-version detection and moderate timing
- Live progress, cancellation, and result table with CSV, JSON, and HTML exports
- Project-level reports and scan history saved locally in the app's webview storage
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

## Download installers

Open the repository's **Releases** page to download the installers produced
for tagged versions: Linux x86-64 `.deb` and AppImage, Windows x86-64 `.exe`
installer, and macOS `.dmg`. The macOS image is unsigned and may require
confirming the first launch in Gatekeeper. Install Nmap separately; it is not
bundled with the application.

Install the Debian package on Kali/Debian with:

```bash
sudo apt install ./nmap-command-center_VERSION_amd64.deb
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
3. Choose a scan profile and review its port range.
4. Confirm authorization for the selected target and start the scan.
5. Follow progress, cancel if needed, review discovered ports, and export results or reports.

The backend accepts only RFC1918 private or loopback IPv4 literals and CIDR ranges. Hostnames (including website URLs) and public Internet targets are rejected. Each project scope entry is capped at 4,096 addresses, each scan target at 256 addresses, and custom port scans at 1,000 unique ports. The app does not expose arbitrary Nmap arguments, NSE scripts, OS detection, UDP scans, or evasion options.

## Development checks

```bash
cd src-tauri
cargo test
cd ..
npm run build
```

## Data and privacy

Project scope and scan history are stored locally in the app's webview storage. Scan output is not uploaded to a service. Nmap must be installed separately; this application invokes the local `nmap` executable.
