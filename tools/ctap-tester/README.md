# CTAP Tester

`ctap-tester` runs CTAP2, CTAP1/U2F, and CTAPHID integration tests ported from
OpenSK's test suite. Each test declares the device capabilities and interaction
modes it requires; unsupported tests are automatically skipped with a reason.

It supports two backends over the same 64-byte HID packet transport:

- **USB HID (`--backend usb`)**: tests any physical FIDO2/U2F USB security key
  using `hidapi` (Linux, macOS, Windows).
- **Software (`--backend software`)**: runs against in-process OpenSK for fast,
  deterministic host testing.

## Prerequisites

- A Rust toolchain (`rustup`).
- On Linux, `libudev` development headers (`libudev-dev` on Debian/Ubuntu) and
  permission to open the key's `/dev/hidraw*` device node.

To build only the USB runner without compiling in-process OpenSK:

```sh
cd tools/ctap-tester
cargo build --no-default-features --features usb
```

## Testing any USB security key

Run commands below from `tools/ctap-tester/`. Use `cargo run -- --help` for the
full list of CLI options and defaults, and `cargo run -- --list` for the current
suites, test IDs, and execution phases.

**Warning:** `--allow-reset` creates/deletes credentials, sets and blocks PINs,
modifies authenticator config, and runs `AuthenticatorReset`, which wipes the
key. Only pass `--allow-reset` against a dedicated test key.

### Safe read-only run

By default, USB runs execute only stateless tests and skip tests that mutate
device state or require a replug:

```sh
cargo run -- --backend usb
```

### Full interactive run

To run all applicable tests with prompts for button touches and USB replugs:

```sh
cargo run -- --backend usb --allow-reset --replug human --include-slow
```

Tests are ordered by phase (`Stateless` -> `NoPinReversible` -> `SharedPin` ->
`Bio` -> `Destructive`) to minimize replugs. Pass `--bio none` if the key has no
fingerprint sensor or you want to skip biometric tests.

### Filtering devices and tests

```sh
# List available tests and their phases
cargo run -- --list

# Target a specific USB key when multiple keys are attached
cargo run -- --backend usb --vid 1050 --pid 0407 --serial 12345678

# Run a single suite or substring match and stop on first failure
cargo run -- --backend usb --suite ctap2_core --filter hmac_secret --fail-fast -v
```

## Automated runs without touch or replug

If you are testing a **non-OpenSK security key** (or developing your own FIDO2
firmware) and want unattended CI or bench runs, touch and replug are configured
independently.

### Replug without unplugging

Pure OS-level USB resets (`usbreset`, `USBDEVFS_RESET`, Linux sysfs `authorized`
toggling, macOS `USBDeviceReEnumerate`) do **not** cut 5 V VBUS power. Most
FIDO2 keys keep RAM powered across a bus reset, so `PIN_AUTH_BLOCKED` does not
clear and the post-boot `AuthenticatorReset` window does not reopen. This is
intentional in CTAP2 to prevent host malware from resetting keys without
physical access.

Your options are:

1. **Switchable USB hub with `uhubctl` (works on any USB key).**
   Use a USB hub that genuinely implements Per-Port Power Switching (PPPS)—for
   example a hub listed by [uhubctl](https://github.com/mvp/uhubctl) or a
   programmable lab hub such as Yepkit YKUSH or Acroname—and pass the
   power-cycle command via `--replug-cmd`:

    ```sh
    cargo run -- --backend usb --allow-reset --include-slow \
      --replug-cmd "uhubctl -l <hub> -p <port> -a cycle"
    ```

    `ctap-tester` runs the command, waits for USB re-enumeration, reopens the
    HID device, and allocates a fresh CTAPHID channel.

2. **Skip replug tests (`--replug none`).**
   If no switchable hub is available, pass `--replug none`. Only tests requiring
   power cycles or factory resets are skipped.

3. **Add a dev-only soft-replug command to your firmware (`--replug vendor`).**
   If you control the security key's firmware and want fast unattended replugs
   without extra hub hardware, add a **development/testing-only** build flag
   that handles CTAP2 vendor command `0x42`:

    - **Request**: CTAPHID `CBOR` message with 1-byte payload `[0x42]`. Return
      `CTAP1_ERR_INVALID_LENGTH` (`0x03`) if trailing bytes are present.
    - **Response**: send `CTAP2_OK` (`[0x00]`) over HID.
    - **Action**: immediately after transmitting the reply, re-initialize
      volatile authenticator state in place while preserving persistent flash
      storage—clearing allocated CTAPHID channels, channel locks,
      `PIN_AUTH_BLOCKED` counters, and active tokens, and opening a fresh
      post-boot `AuthenticatorReset` window before handling the next
      `CTAPHID_INIT`.

    Never enable this command in production builds. Run `ctap-tester` with:

    ```sh
    cargo run -- --backend usb --allow-reset --include-slow --replug vendor
    ```

### Touch without pressing a button

- **Stock / production keys**: use `--touch human` (the USB default) and follow
  the stdout prompts.
- **Custom dev/test firmware**: add a **development/testing-only** build flag
  that automatically approves user-presence checks without waiting for a button
  press:
    - For CTAP2 (`MakeCredential`, `GetAssertion`, `Reset`, `Selection`),
      return user-presence granted immediately.
    - For CTAP1/U2F (`Register`, `Authenticate`), grant user presence so the
      next U2F poll succeeds instead of returning `0x6985` indefinitely.

  Never enable this flag in production builds. Run `ctap-tester` with
  `--touch auto-touch` so tests that expect *no* touch (timeouts,
  `CTAPHID_CANCEL`, or verifying UP was skipped) are skipped rather than
  failing.
- **Debug fingerprint firmware**: if your dev firmware uses a mock or
  always-matching sensor, pass `--bio auto-match` to skip tests requiring a
  non-matching finger or UV timeout.

### Example unattended command for a non-OpenSK key

With a switchable hub and a dev auto-touch build:

```sh
cargo run -- --backend usb \
  --customization my_key.toml \
  --touch auto-touch \
  --bio none \
  --replug-cmd "uhubctl -l <hub> -p <port> -a cycle" \
  --allow-reset \
  --include-slow
```

If your dev firmware implements vendor command `0x42`, replace
`--replug-cmd ...` with `--replug vendor`.

## Device customization

`ctap-tester` probes capabilities automatically via `CTAPHID_INIT`,
`AuthenticatorGetInfo`, and (when advertised) `GetFingerprintSensorInfo`.

For non-OpenSK keys, or keys with behaviors `GetInfo` cannot express, pass a
TOML file via `--customization <path>`. See `RunnerCustomization` in
[src/customization.rs](src/customization.rs) for the full schema and defaults.
For example, for a third-party key:

```toml
# Disable OpenSK-specific GetInfo / UV retry assertions.
is_opensk = false

# Override any fields that differ from defaults in src/customization.rs.
has_u2f_attestation = true
```

When `--customization` is supplied, probed values such as
`allows_pin_protocol_v1` and `enterprise_attestation_mode` are checked against
`GetInfo` at startup so mismatched configs fail fast.

## Testing OpenSK

### In software (no hardware)

Runs each test against a fresh in-process OpenSK instance over simulated 64-byte
HID packets:

```sh
cd tools/ctap-tester

# Default features (includes simulated fingerprint sensor)
cargo run -- --backend software

# Without fingerprint support
cargo run --no-default-features --features software -- --backend software

# Runner self-tests (isolated, shared-session, and auto-touch simulations)
cargo test
```

### On an OpenSK dev board over USB

From the repository root, flash a supported target (see `./flash.sh --help` for
targets and default features):

1. **Standard interactive firmware** (human touch and replug):

    ```sh
    ./flash.sh nrf52840dk
    cd tools/ctap-tester
    cargo run -- --backend usb --allow-reset --replug human --bio none --include-slow
    ```

2. **Unattended dev firmware without touch or replug** (`auto-touch` and
   `vendor-replug` are defined in the root [Cargo.toml](../../Cargo.toml);
   **development/testing only—do not ship**):

    ```sh
    ./flash.sh --features=ctap1,config-command,es384,auto-touch,vendor-replug nrf52840dk
    cd tools/ctap-tester
    cargo run -- --backend usb \
      --touch auto-touch \
      --bio none \
      --replug vendor \
      --allow-reset \
      --include-slow
    ```

3. **Unattended dev firmware with real MCU reboot via Wasefire** (requires the
   `wasefire` CLI; omits `vendor-replug`):

    ```sh
    ./flash.sh --features=ctap1,config-command,es384,auto-touch nrf52840dk
    cd tools/ctap-tester
    cargo run -- --backend usb \
      --touch auto-touch \
      --bio none \
      --replug-cmd "wasefire platform-reboot" \
      --allow-reset \
      --include-slow
    ```
