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

extern crate alloc;

pub mod ctap;
pub mod customization;
pub mod hid;
pub mod runner;
pub mod suites;

#[cfg(test)]
mod tests {
    use crate::suites::all_tests;
    use std::collections::BTreeSet;

    #[test]
    fn all_test_ids_are_unique() {
        let specs = all_tests();
        let mut seen = BTreeSet::new();
        for spec in &specs {
            assert!(
                seen.insert(spec.id),
                "duplicate test id registered: {}",
                spec.id
            );
        }
        assert!(!specs.is_empty());
    }

    #[cfg(feature = "software")]
    #[test]
    fn software_suite_passes() {
        use crate::customization::RunnerCustomization;
        use crate::hid::transport::{BioMode, ReplugMode, TouchMode};
        use crate::runner::{RunnerConfig, run_software_suite};

        let config = RunnerConfig {
            touch_mode: TouchMode::Software,
            bio_mode: if cfg!(feature = "software_bio") {
                BioMode::Software
            } else {
                BioMode::None
            },
            replug_mode: ReplugMode::Software,
            allow_reset: true,
            include_slow: true,
            filter: None,
            suite_filter: None,
            fail_fast: false,
            verbose: false,
            customization: RunnerCustomization::default(),
            has_explicit_customization: false,
        };
        let summary = run_software_suite(&all_tests(), &config).expect("software suite run failed");
        assert!(
            summary.is_ok(),
            "{} software tests failed (passed={}, skipped={})",
            summary.failed,
            summary.passed,
            summary.skipped
        );
        assert!(summary.passed > 0, "expected at least one test to pass");
    }

    #[cfg(feature = "software")]
    #[test]
    fn shared_session_hardware_suite_passes() {
        use crate::customization::RunnerCustomization;
        use crate::hid::software::SoftwareBackend;
        use crate::hid::transport::{BioMode, ReplugMode, TouchMode};
        use crate::runner::{RunnerConfig, run_hardware_suite};

        let custom = RunnerCustomization::default();
        let config = RunnerConfig {
            touch_mode: TouchMode::Software,
            bio_mode: if cfg!(feature = "software_bio") {
                BioMode::Software
            } else {
                BioMode::None
            },
            replug_mode: ReplugMode::Software,
            allow_reset: true,
            include_slow: true,
            filter: None,
            suite_filter: None,
            fail_fast: false,
            verbose: false,
            customization: custom.clone(),
            has_explicit_customization: true,
        };
        let backend = SoftwareBackend::new(custom);
        let summary = run_hardware_suite(&all_tests(), Box::new(backend), &config)
            .expect("shared-session suite run failed");
        assert!(
            summary.is_ok(),
            "{} shared-session tests failed (passed={}, skipped={})",
            summary.failed,
            summary.passed,
            summary.skipped
        );
        assert!(
            summary.passed > 180,
            "expected most tests to pass, got {}",
            summary.passed
        );
    }

    #[cfg(feature = "software")]
    #[test]
    fn auto_touch_no_replug_hardware_suite_passes() {
        use crate::customization::RunnerCustomization;
        use crate::hid::software::SoftwareBackend;
        use crate::hid::transport::{BioMode, ReplugMode, TouchMode};
        use crate::runner::{RunnerConfig, run_hardware_suite};

        let custom = RunnerCustomization::default();
        let config = RunnerConfig {
            touch_mode: TouchMode::AutoTouch,
            bio_mode: if cfg!(feature = "software_bio") {
                BioMode::AutoMatch
            } else {
                BioMode::None
            },
            replug_mode: ReplugMode::None,
            allow_reset: true,
            include_slow: true,
            filter: None,
            suite_filter: None,
            fail_fast: false,
            verbose: false,
            customization: custom.clone(),
            has_explicit_customization: true,
        };
        let backend = SoftwareBackend::new(custom);
        let summary = run_hardware_suite(&all_tests(), Box::new(backend), &config)
            .expect("auto-touch suite run failed");
        assert!(
            summary.is_ok(),
            "{} auto-touch tests failed (passed={}, skipped={})",
            summary.failed,
            summary.passed,
            summary.skipped
        );
        assert!(
            summary.skipped > 0,
            "expected no-touch/replug tests to skip"
        );
    }
}
