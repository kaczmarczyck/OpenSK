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

pub mod bio;
pub mod client_pin;
pub mod config;
pub mod cred_mgmt;
pub mod ctap1;
pub mod ctap2_core;
pub mod hid;
pub mod large_blobs;

use crate::runner::TestSpec;

pub fn all_tests() -> Vec<TestSpec> {
    let mut specs = Vec::new();
    specs.extend(hid::tests());
    specs.extend(ctap2_core::tests());
    specs.extend(client_pin::tests());
    specs.extend(config::tests());
    specs.extend(cred_mgmt::tests());
    specs.extend(large_blobs::tests());
    specs.extend(ctap1::tests());
    specs.extend(bio::tests());
    specs
}
