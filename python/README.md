# Robocap Decryption SDK - Python

Python implementation of the Robocap customer-side decryption SDK. It provides:

- A core SDK package for RSA key vault operations, CENC MP4 decryption, and
  decryption plus verification of encrypted MCAP recordings.
- Customer-facing interactive commands for import, decrypt, and delete flows.

The shared vault layout, CENC metadata format, and cross-language expectations live in the repository-level [`../spec/`](../spec) directory.

## Requirements

- Python 3.10+
- `ffmpeg` and `ffprobe` on `PATH` for CENC MP4 decrypt operations (not needed for MCAP)

## Install

From this repository checkout:

```bash
cd python
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

For development and the full test suite, install the `dev` extra:

```bash
pip install -e ".[dev]"
```

## Package Layout

```text
src/robocap_decryption_sdk/   Core SDK: vault layout, RSA import/delete, CENC decrypt
src/robocap_customer/         Interactive customer CLI workflows and batch decrypt
scripts/                      Utility scripts for key generation/import/diagnostics
tests/                        Unit tests for SDK and customer flows
```

## Device ID and MP4 tags (v2)

Decrypt does **not** take a customer/device id from the caller. The vault directory name is resolved from MP4 format tags by **filename prefix**:

| Filename prefix | Vault directory ID source |
|-----------------|---------------------------|
| `robocap_*` | `cenc_customer_id`, else **`deviceid`** |
| `robowrist_*` | **`host`** (required) |
| other | same as `robocap_*` |

Also required: `cenc_cek_wrapped_b64` (Base64 of 256-byte RSA-OAEP wrapped CEK).

Import/delete CLI still use `--customer-id`; that value is the **vault directory name** and should match the Device ID that videos will resolve to (`deviceid` / `host` as above).

**Breaking in 2.1.0:** the old fallback tag `username` is removed. Videos that only carry `username` must be re-tagged or renamed/processed under the rules above.

The full cross-SDK contract for these tags — including the optional session
device binding (`ERR_DEVICE_BINDING_MISMATCH`) — is specified in
[`../spec/cenc-tags.md`](../spec/cenc-tags.md).

This Python package is **local-vault only** (no cloud key fetch / cloud decrypt path).

## Core SDK CLI

The `robocap-decryption-sdk` command is the lower-level JSON-emitting CLI. It is useful for automation and tests.

```bash
robocap-decryption-sdk import-rsa \
  --customer-id DEVICE_ID \
  --public-key /path/to/rsa_public_spki.pem \
  --private-key /path/to/rsa_private_pkcs8.pem \
  --rsa-key-version 1

robocap-decryption-sdk decrypt-cenc \
  --mp4-path /path/to/encrypted.mp4 \
  --private-key /path/to/user_private.pem \
  --output-dir /path/to/output

robocap-decryption-sdk delete-rsa \
  --customer-id DEVICE_ID \
  --rsa-key-version 1
```

By default, the core SDK stores its vault under `~/.robocap-sdk`. Override that with `ROBOCAP_SDK_ROOT` or pass `--sdk-root` to the CLI commands.

## Customer Interactive CLIs

These commands are the higher-level customer workflow. They prompt for paths, save customer settings in `{vault}/customer_config.json`, and operate against the vault path you provide.

```text
robocap-customer-import   Import or generate RSA key bundles into a vault
robocap-customer-decrypt  Batch decrypt CENC MP4 files and encrypted MCAP recordings from a session folder
robocap-customer-delete   Delete one imported RSA key version from a vault
```

Use the same vault path for all three commands.

### Key Bundles

A key bundle contains:

```text
rsa_public_spki.pem
rsa_private_pkcs8.pem
user_private.pem          optional; prompted separately when absent
```

`robocap-customer-import` accepts either a directory that directly contains the two RSA PEM files or a parent directory with valid immediate child bundle directories. If no bundle exists, the import flow can generate keys for you.

### Batch Decrypt Behavior

`robocap-customer-decrypt` recursively scans an input directory for encrypted MP4 files and encrypted MCAP recordings, preflights each file, decrypts to the selected output directory, and copies plain `.db` files after all decrypts succeed. Existing output files are handled through the same skip/overwrite conflict flow used by the API.

For MCAP recordings the summary ends with an `MCAP verification:` list that says, per file, what was verified (see [Encrypted MCAP recordings](#encrypted-mcap-recordings)). A recording that fails verification is reported under `Failed files` and is not written. Unfinished `.mcap.part` files are listed as ignored: let the device repair them first.

## Python API (MP4)

The public SDK functions are exported from `robocap_decryption_sdk`:

```python
from pathlib import Path

from robocap_decryption_sdk import decrypt_cenc_mp4, delete_rsa_key_version, import_rsa_key_version
from robocap_decryption_sdk.models.key_meta import RsaKeyMeta
```

Main operations:

- `import_rsa_key_version(...)`
- `delete_rsa_key_version(...)`
- `delete_rsa_key_dir(...)`
- `decrypt_cenc_mp4(...)` — reads Device ID from MP4 tags; optional `session_device_id` binding
- `decrypt_mcap(...)`, `mcap_info(...)` — see [Encrypted MCAP recordings](#encrypted-mcap-recordings)
- `verify_customer_private_key(...)`

SDK errors are raised as `RobocapError` and include structured error codes for CLI callers.

This SDK is offline and local-only. It ships no HTTP server and no network
listener. Exposing these operations over a network is out of scope for this
repository; if you build a service on top of the SDK, authentication and
authorization are your responsibility.

## Encrypted MCAP recordings

In MCAP recording mode the device writes `.mcap` files whose chunks (all video
frames and sensor samples) are encrypted with AES-128-GCM under a per-file key
(CEK). The CEK is stored in the file wrapped with the device's RSA public key,
exactly like CENC MP4. The GCM tags also authenticate the parts left in the
clear, so decryption tells you whether the file was changed. The full contract
is in [`../spec/mcap-encryption.md`](../spec/mcap-encryption.md).

### Which keys are used

The MCAP file names its device in the `robocap_id` field of its
`robocap.encryption` record. **Import the device's keys under that id**
(`--customer-id <robocap_id>`). The SDK tries each 2048-bit key version stored
under that id, so the vault version numbers do not need to match the file's
`key_version`. Use `mcap-info` to see a file's `robocap_id` without any key:

```bash
robocap-decryption-sdk mcap-info --mcap-path /path/to/recording.mcap
robocap-decryption-sdk mcap-info --mcap-path /path/to/recording.mcap --metadata-out metadata.json
```

`mcap-info` prints what the file keeps in the clear (device id, key version,
whether `robocap.auth` is present, chunk and message counts, `metadata.json`).
It verifies nothing: verification needs the key and happens while decrypting.

### Decrypt one file

```bash
robocap-decryption-sdk decrypt-mcap \
  --mcap-path /path/to/recording.mcap \
  --private-key /path/to/user_private.pem \
  --output-dir /path/to/output
```

The output is a standard MCAP (same file name, in `--output-dir`) that Foxglove,
the `mcap` CLI and the converter read directly. It is byte for byte the file
the device would have written without encryption. Output is only written when
every check passed; on any failure the command exits with status 1, prints a
JSON error on stderr and leaves no output file.

Options:

| Option | Effect |
|--------|--------|
| `--session-device-id ID` | Refuse files whose `robocap_id` is not `ID` (`ERR_DEVICE_BINDING_MISMATCH`) |
| `--skip-bad` | Leave out chunks that fail their checks instead of stopping; the result says `"complete": false` |
| `--allow-unauthenticated-tail` | Decrypt a file that lacks `robocap.auth` and is not marked as repaired (normally refused) |

### Reading the verification result

On success the JSON output carries `verification`, `complete` and a readable
`verification_text`:

```json
{"status": "ok", "output_path": "/out/recording.mcap", "customer_id": "DEVICE_ID",
 "rsa_key_version": 1, "key_version": "1", "scheme": "robocap-mcap-aes128gcm/1",
 "chunks": 120, "skipped_chunks": 0, "messages": 98000, "complete": true,
 "verification": "authenticated", "verification_text": "authenticated: data, descriptions, metadata and the set of chunks"}
```

| `verification` | What you can rely on |
|----------------|----------------------|
| `authenticated` | Everything: sensor data, the stream descriptions (topics, schemas), `metadata.json`, the `robocap` record, and that no chunk was removed, added or reordered |
| `repaired` | The device repaired this file after a power loss or crash. The data that is there and its descriptions are authentic; `metadata.json`, the `robocap` record and whether chunks are missing at the end **cannot be verified** |
| `tail_unauthenticated` | Only with `--allow-unauthenticated-tail`: same as `repaired`, for a file that does not say it was repaired |

`"complete": false` (only with `--skip-bad`) means some chunks were left out;
`verification` then describes the file as recorded, not the output.

### When decryption is refused

| Error | Meaning |
|-------|---------|
| `ERR_MCAP_CHUNK_AUTH` | Sensor data, its index, or a description (topic, schema, key record) was changed |
| `ERR_MCAP_CHUNK_SEQUENCE` | Chunks were removed, duplicated or reordered |
| `ERR_MCAP_TAIL_AUTH` | `metadata.json` or the `robocap` record was changed, chunks were removed at the end, or records were added after the authentication record |
| `ERR_MCAP_TAIL_MISSING` | The authentication record is missing and the file is not marked as repaired: it was cut short or changed |
| `ERR_MCAP_CHUNK_DAMAGED` | Accidental corruption (CRC mismatch) |
| `ERR_MCAP_UNCLOSED` | Unfinished recording (`.mcap.part`): let the device repair it, then copy it again |
| `ERR_MCAP_NOT_ENCRYPTED` | Plain MCAP: nothing to decrypt, use it as is |
| `ERR_MCAP_SCHEME_UNSUPPORTED` | Encryption format not supported by this SDK |
| `ERR_KEY_OWNERSHIP_FAILED` / `ERR_CENC_CEKA_TRIAL_FAILED` | Wrong user key, or the vault does not hold this device's key |

The complete list is in [`../spec/mcap-encryption.md`](../spec/mcap-encryption.md#error-codes).

Limits: the scheme proves that a file is unchanged since it was written with
its key; it does not prove which device wrote it, since anyone with the device
public key can produce a valid file. For `repaired` files the SDK vouches for
the chunks that are present, not that none are missing.

### Python API

```python
from pathlib import Path

from robocap_decryption_sdk import McapVerification, decrypt_mcap, mcap_info

info = mcap_info(Path("recording.mcap"))        # no key needed
print(info.robocap_id, info.key_version, info.auth_present)

result = decrypt_mcap(
    Path("recording.mcap"),
    Path("user_private.pem").read_bytes(),
    Path("out"),
    sdk_root=Path("~/robocap-vault").expanduser(),
)
if result.verification is not McapVerification.AUTHENTICATED:
    print("warning:", result.verification_text())
```

Memory use stays at about one chunk (a few MB) regardless of file size.

### Building your own decryption tool

You do not have to use this SDK to decrypt MCAP recordings. Everything needed
to write a decryptor in any language is in
[`../spec/mcap-encryption.md`](../spec/mcap-encryption.md): Part A is the
format and the checks every decryptor must make; Part B is only how this SDK
manages keys. To prove your tool right:

1. Run it against the shared fixtures with the checker, which needs only
   Python 3:

   ```bash
   python scripts/mcap_conformance.py --cmd "mytool --key {key} {options} {src} {dst}"
   ```

   Add `--byte-exact` if your output follows Appendix B of the spec.
2. When an authentication check fails, compare your intermediate values (CEK,
   description digest, AAD, tags) with
   [`../test-vectors/mcap/intermediate.json`](../test-vectors/mcap/README.md).

## Tests

Run the full Python test suite from the `python/` directory:

```bash
pip install -e ".[dev]"
pytest
```

The tests cover the core SDK, customer interactive workflows, and batch decrypt logic.

## Utility Scripts

The `scripts/` directory contains standalone helpers for diagnostics and fixture workflows:

```text
generate_cenc_rsa_2048.py
generate_mcap_test_vectors.py
mcap_conformance.py
import_cenc_keys.py
diagnose_cek_unwrap.py
robocap_customer_decrypt.py
```

Prefer the installed console scripts for normal use; keep these scripts for manual verification and troubleshooting.
