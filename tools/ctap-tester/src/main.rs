// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use clap::{Parser, ValueEnum};
use ctap_tester::customization::RunnerCustomization;
use ctap_tester::hid::transport::{BioMode, ReplugMode, TouchMode};
use ctap_tester::runner::RunnerConfig;
use ctap_tester::suites::all_tests;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum BackendArg {
    Software,
    Usb,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum ReplugArg {
    Auto,
    Human,
    Vendor,
    None,
}

#[derive(Parser, Debug)]
#[command(
    name = "ctap-tester",
    about = "Run OpenSK CTAP/HID integration tests against software OpenSK or a USB security key"
)]
struct Cli {
    /// Target backend to run tests against.
    #[arg(long, value_enum, default_value_t = BackendArg::Software)]
    backend: BackendArg,

    /// Touch interaction mode (defaults to software in software mode, human in USB mode).
    #[arg(long, value_enum)]
    touch: Option<TouchMode>,

    /// Fingerprint interaction mode (defaults to software in software mode, human on USB).
    #[arg(long, value_enum)]
    bio: Option<BioMode>,

    /// Replug / power-cycle mode.
    #[arg(long, value_enum, default_value_t = ReplugArg::Auto)]
    replug: ReplugArg,

    /// External shell command to power-cycle the USB device (overrides --replug).
    #[arg(long)]
    replug_cmd: Option<String>,

    /// Allow state-mutating and AuthenticatorReset tests on a physical USB key.
    #[arg(long)]
    allow_reset: bool,

    /// Include tests requiring 10-30s real-time waits (always enabled in software mode).
    #[arg(long)]
    include_slow: bool,

    /// Optional TOML file describing device customization.
    #[arg(long)]
    customization: Option<PathBuf>,

    /// Only run tests whose ID contains this substring.
    #[arg(long)]
    filter: Option<String>,

    /// Only run tests in a single suite (hid, ctap2_core, client_pin, config, cred_mgmt, large_blobs, ctap1, bio).
    #[arg(long)]
    suite: Option<String>,

    /// List available tests without executing them.
    #[arg(long)]
    list: bool,

    /// Stop after the first failing test.
    #[arg(long)]
    fail_fast: bool,

    /// Print per-test timings.
    #[arg(long, short)]
    verbose: bool,

    /// USB vendor ID filter in hex (e.g. 18d1).
    #[arg(long, value_parser = parse_hex_u16)]
    vid: Option<u16>,

    /// USB product ID filter in hex (e.g. 0239).
    #[arg(long, value_parser = parse_hex_u16)]
    pid: Option<u16>,

    /// USB device serial number filter.
    #[arg(long)]
    serial: Option<String>,

    /// Exact hidapi device path filter.
    #[arg(long)]
    path: Option<String>,
}

fn parse_hex_u16(s: &str) -> Result<u16, String> {
    let trimmed = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    u16::from_str_radix(trimmed, 16).map_err(|e| format!("invalid hex u16 '{s}': {e}"))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let specs = all_tests();

    if cli.list {
        for spec in &specs {
            if let Some(ref s) = cli.suite
                && spec.suite != s
            {
                continue;
            }
            if let Some(ref f) = cli.filter
                && !spec.id.contains(f.as_str())
            {
                continue;
            }
            println!("{:<56} [{:?}]", spec.id, spec.phase);
        }
        println!("Total: {} tests", specs.len());
        return ExitCode::SUCCESS;
    }

    let (customization, has_explicit_customization) = match cli.customization {
        Some(ref path) => match RunnerCustomization::from_toml_file(path) {
            Ok(c) => (c, true),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => (RunnerCustomization::default(), false),
    };

    let touch_mode = cli.touch.unwrap_or(match cli.backend {
        BackendArg::Software => TouchMode::Software,
        BackendArg::Usb => TouchMode::Human,
    });

    let bio_mode = cli.bio.unwrap_or(match cli.backend {
        BackendArg::Software => {
            if cfg!(feature = "software_bio") {
                BioMode::Software
            } else {
                BioMode::None
            }
        }
        BackendArg::Usb => BioMode::Human,
    });

    let replug_mode = if let Some(cmd) = cli.replug_cmd {
        ReplugMode::Command(cmd)
    } else {
        match (cli.backend, cli.replug) {
            (BackendArg::Software, ReplugArg::Auto) => ReplugMode::Software,
            (BackendArg::Usb, ReplugArg::Auto) | (_, ReplugArg::Human) => ReplugMode::Human,
            (_, ReplugArg::Vendor) => ReplugMode::Vendor,
            (_, ReplugArg::None) => ReplugMode::None,
        }
    };

    let config = RunnerConfig {
        touch_mode,
        bio_mode,
        replug_mode: replug_mode.clone(),
        allow_reset: cli.allow_reset || cli.backend == BackendArg::Software,
        include_slow: cli.include_slow || cli.backend == BackendArg::Software,
        filter: cli.filter,
        suite_filter: cli.suite,
        fail_fast: cli.fail_fast,
        verbose: cli.verbose,
        customization,
        has_explicit_customization,
    };

    let summary_res = match cli.backend {
        BackendArg::Software => run_software(&specs, &config),
        BackendArg::Usb => run_usb(&specs, &config, cli.vid, cli.pid, cli.serial, cli.path),
    };

    match summary_res {
        Ok(summary) => {
            println!(
                "\nSummary: {} passed, {} failed, {} skipped (total {})",
                summary.passed,
                summary.failed,
                summary.skipped,
                summary.reports.len()
            );
            if summary.is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(feature = "software")]
fn run_software(
    specs: &[ctap_tester::runner::TestSpec],
    config: &RunnerConfig,
) -> Result<ctap_tester::runner::RunSummary, String> {
    ctap_tester::runner::run_software_suite(specs, config)
}

#[cfg(not(feature = "software"))]
fn run_software(
    _specs: &[ctap_tester::runner::TestSpec],
    _config: &RunnerConfig,
) -> Result<ctap_tester::runner::RunSummary, String> {
    Err("binary was built without the `software` feature".into())
}

#[cfg(feature = "usb")]
fn run_usb(
    specs: &[ctap_tester::runner::TestSpec],
    config: &RunnerConfig,
    vid: Option<u16>,
    pid: Option<u16>,
    serial: Option<String>,
    path: Option<String>,
) -> Result<ctap_tester::runner::RunSummary, String> {
    use ctap_tester::hid::usb::{UsbFilter, UsbHidBackend};
    let filter = UsbFilter {
        vid,
        pid,
        serial,
        path,
    };
    let backend = UsbHidBackend::open(
        filter,
        config.touch_mode,
        config.bio_mode,
        config.replug_mode.clone(),
    )
    .map_err(|e| format!("failed to open USB security key: {e}"))?;
    println!(
        "Connected to USB security key: {}",
        backend.device_summary()
    );
    ctap_tester::runner::run_hardware_suite(specs, Box::new(backend), config)
}

#[cfg(not(feature = "usb"))]
fn run_usb(
    _specs: &[ctap_tester::runner::TestSpec],
    _config: &RunnerConfig,
    _vid: Option<u16>,
    _pid: Option<u16>,
    _serial: Option<String>,
    _path: Option<String>,
) -> Result<ctap_tester::runner::RunSummary, String> {
    Err("binary was built without the `usb` feature".into())
}
