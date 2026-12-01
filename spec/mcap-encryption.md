# Encrypted MCAP recordings — decryption & verification

Robocap devices in MCAP recording mode write `.mcap` files whose messages are
encrypted and whose remaining parts are authenticated. This document is the
contract for **anyone who decrypts them**: the Python and Ruby SDKs in this
repository, and tools you build yourself in any language.

- **Part A** (normative) — the file format and the checks every decryptor
  must make. Implement this to decrypt and verify correctly.
- **Part B** (this SDK only) — how the SDKs find the key in their vault, their
  options and error codes. You may follow it, but you do not have to.
- **Conformance** — fixtures, intermediate values and a checker script to
  prove your implementation right.
- **Appendix A** — byte layout of every MCAP record involved.
- **Appendix B** — how to produce output byte-identical to the SDKs (optional).

The words MUST, MUST NOT and MAY are used as in RFC 2119. Introduced in SDK
v2.2.0.

---

# Part A — Format and verification (normative)

## A.1 What is encrypted

Only the **chunks** are encrypted, i.e. every message (video frames, IMU and
magnetometer samples, their channel ids and timestamps). Every other record is
a plain MCAP record, so summary readers such as `mcap info` still work, while
readers that open chunks fail on the unknown compression `aes-128-gcm`.

| Part | Encrypted | Authenticated by |
|------|-----------|------------------|
| Header, Metadata `robocap.encryption`, Schemas, Channels | no | the description digest (A.4) in every chunk's AAD |
| Chunk (all messages) | **yes** | its GCM tag |
| Message Index records of a chunk | no | that chunk's AAD |
| Attachment `metadata.json`, Metadata `robocap` | no | `robocap.auth` (closed files only) |
| Metadata `robocap.auth` | no | it is the tail tag itself |
| Data End, Summary, Footer | no | not needed: a decryptor rebuilds them |

The MCAP container itself is specified at <https://mcap.dev/spec>.
[Appendix A](#appendix-a--record-layouts) lists the layout of every record
this document relies on. Integers are little-endian unless marked BE.
"Record bytes" always means the whole record: 1-byte opcode, u64 length,
content.

## A.2 Detecting an encrypted file

A file is encrypted when it carries a Metadata record named
`robocap.encryption`; the device writes it right after the Header. The file
extension stays `.mcap`. A file without a Footer was never closed (for
example an unrepaired `.mcap.part`) and MUST be refused.

## A.3 The key record and the CEK

Metadata `robocap.encryption`:

| Key | Value |
|-----|-------|
| `scheme` | `robocap-mcap-aes128gcm/1`. Any other value MUST be refused |
| `robocap_id` | Device id, `^[A-Za-z0-9_-]+$`. Selects which device's private key opens the file |
| `key_version` | The device's key version when the file was recorded (decimal string) |
| `cek_wrapped_b64` | Base64 (strict, padded) of the wrapped content key; 256 bytes once decoded |

The content key (CEK, 16 bytes) is RSA-OAEP unwrapped with the device's
RSA-2048 private key: OAEP hash **SHA-256**, MGF1 hash **SHA-256**, empty
label. The result MUST be exactly 16 bytes. How you find the private key for
`(robocap_id, key_version)` is up to you ([Part B](#part-b--key-handling-in-this-sdk)
describes what the SDKs do).

The key record is read before anything is authenticated: do not use
`robocap_id` or `key_version` in a file path without checking their format
first.

## A.4 Description digest

`D` is a running SHA-256 over the record bytes of, **in file order**: the
Header, the `robocap.encryption` record, every Schema and every Channel —
including Channels written between chunks. Chunk `k` uses `D_k`, the digest
of every such record written before it. `D_final` covers all of them,
including Channels after the last chunk.

Records in the Summary (after Data End) are copies and are **not** part of
the digest.

## A.5 Chunk envelope and AAD

An encrypted Chunk has `uncompressed_size` = `L` (plaintext length),
`uncompressed_crc` = 0, `compression` = `aes-128-gcm` and `records` = the
envelope:

```
offset  size  content
0       12    nonce = BE32(0) || BE64(chunk_seq)
12      L     AES-128-GCM ciphertext
12+L    16    GCM tag
28+L    4     number of Message Index records that follow this chunk (u32)
32+L    4     CRC-32 (IEEE, as zlib) of the previous 32+L bytes (u32)
```

The envelope is therefore `L + 36` bytes. `chunk_seq` counts chunks in file
order from 0. The plaintext is the chunk's message records, as in an
uncompressed MCAP chunk. The AAD of chunk `k` is the concatenation of:

```
"robocap-mcap-chunk"                       18 bytes ASCII
BE64(chunk_seq)                            8
LE64(message_start_time)                   8
LE64(message_end_time)                     8
LE64(uncompressed_size)                    8
LE32(number of its Message Index records)  4
D_k                                        32
record bytes of its Message Indexes, in file order
```

The Message Index records of a chunk are the ones that directly follow it.

## A.6 Metadata `robocap.auth`

Written when the file is closed, after `metadata.json` and `robocap`, as **the
last record before Data End**. Values: `tag` = 32 lowercase hex characters,
`chunks` = decimal number of chunks. The tag is AES-128-GCM over an **empty
plaintext** with the CEK, nonce `BE32(1) || BE64(0)` and the AAD:

```
"robocap-mcap-tail"                        17 bytes ASCII
D_final                                    32
LE64(chunk count)                          8
SHA-256(tag_0 || tag_1 || ... || tag_{n-1})  32   every chunk's recorded tag, in order
record bytes of every Attachment and Metadata record other than
robocap.encryption and robocap.auth, in file order
```

## A.7 Repaired files

After a power loss the device repairs the file at boot without any key: it
cuts the file after the last complete chunk and writes new closing records,
but cannot write `robocap.auth`. Such a file says so in its `metadata.json`
attachment: `supplemental.robocap.repair.interrupted` is `true`.

## A.8 Decrypting and verifying

Read the records after the magic in order, up to Data End, then make sure a
Footer follows. A decryptor MUST make these checks and MUST NOT produce output
for a file that fails one (except as allowed by the two options below):

| # | Check | Refusal class |
|---|-------|---------------|
| 1 | The file starts with the magic and a Header, every record is whole, and a Footer follows Data End | `unclosed` (no footer / cut off) |
| 2 | `scheme` is `robocap-mcap-aes128gcm/1` | `unsupported` |
| 3 | The CEK unwraps (A.3) | wrong key |
| 4 | Per chunk: `compression` is `aes-128-gcm`, the envelope is `L + 36` bytes, its CRC-32 holds, its index count equals the Message Index records that follow | `damaged` |
| 5 | Per chunk: the nonce carries the expected `chunk_seq` | `tampered` (chunk missing, duplicated or reordered) |
| 6 | Per chunk: GCM decryption with the AAD of A.5 succeeds | `tampered` |
| 7 | Per chunk: the Message Indexes list every message of the plaintext exactly once, with its channel id and log time, at its offset | `tampered` |
| 8 | `robocap.auth`: `chunks` equals the number of chunks read and the tail tag (A.6) holds | `tampered` |
| 9 | **Nothing but Data End follows `robocap.auth`.** Records after it are covered by no tag | `tampered` |
| 10 | A file without `robocap.auth` is marked repaired (A.7) | `tampered` (cut short or changed) |

A plain MCAP (no `robocap.encryption`) is class `not_encrypted`: there is
nothing to decrypt.

Two optional relaxations, both off by default:

- **skip damaged chunks** — a chunk failing check 4–7 is left out and
  decryption goes on. Its recorded tag still counts for check 8. The result
  MUST say the output is incomplete. If no chunk is left, refuse.
- **allow an unauthenticated tail** — check 10 is skipped; the result MUST say
  the tail is unauthenticated.

## A.9 What a successful result means

A decryptor MUST tell its user which of these applies:

| Level | Applies when | What is verified |
|-------|--------------|------------------|
| `authenticated` | check 8 passed | Data, descriptions (topics, schemas, key record), `metadata.json`, `robocap` and the complete set of chunks |
| `repaired` | no `robocap.auth`, file marked repaired | Chunks present and descriptions. **Not**: `metadata.json`, `robocap`, whether chunks are missing at the end |
| `tail_unauthenticated` | no `robocap.auth`, not marked repaired, decrypted only because the relaxation was asked for | Same as `repaired` |

plus whether the output is **complete** (no chunk skipped).

Limits that apply to every level:

- The repair marker sits in the unauthenticated `metadata.json`: someone
  could drop `robocap.auth` and the last chunks and add the marker. For
  `repaired` files only the chunks present are vouched for.
- The scheme does not prove which device wrote a file: anyone with the
  device's **public** key can produce a file that passes every check.

## A.10 Output

**Required level — a valid decrypted MCAP.** The output MUST be a valid MCAP
file (magic, Header, records, Footer, magic) that contains:

- every Schema, Channel, Attachment and Metadata record of the input
  unchanged, except `robocap.encryption` and `robocap.auth`, which MUST NOT be
  in the output;
- every message of every chunk that was decrypted, unchanged;
- no chunk with compression `aes-128-gcm`.

How chunks, indexes and the summary are laid out is free: any MCAP writer may
be used. Two outputs are equivalent when they carry the same schemas,
channels, messages, attachments and metadata; the conformance checker
compares exactly that.

**Optional level — byte-identical output.** The SDKs write exactly the plain
file the device would have written for the same data, so the result can be
compared by hash. To do the same, follow
[Appendix B](#appendix-b--byte-identical-output).

Write the output to a temporary file and rename it only once every check has
passed, so that a refused file leaves no output behind.


---

# Part B — Key handling in this SDK

The SDKs keep private keys in a local vault (see `vault/keys/<customer_id>/rsa/vN/`):

1. Vault customer id = `robocap_id`. No such directory → `ERR_CUSTOMER_NOT_FOUND`.
2. Ownership: the caller's user private key must match the public key of one
   vault version → otherwise `ERR_KEY_OWNERSHIP_FAILED`.
3. Trial unwrap: every 2048-bit version, ascending, until one opens the CEK →
   otherwise `ERR_CENC_CEKA_TRIAL_FAILED`. Vault version numbers are assigned
   at import time and need not equal the file's `key_version`.
4. Optional session device binding: a given session device id (trimmed) must
   equal `robocap_id`, else `ERR_DEVICE_BINDING_MISMATCH`.

Options: `skip_bad` and `allow_unauthenticated_tail` are the two relaxations
of A.8. The output takes the input's file name in the output directory;
decrypting onto the input itself is refused (`ERR_VAULT_IO`).

Error codes, with the refusal class of A.8:

| Code | Name | Class | Raised when |
|------|------|-------|-------------|
| 8001 | `ERR_MCAP_FORMAT` | — | Not an MCAP, malformed record, unexpected record in the data section |
| 8002 | `ERR_MCAP_NOT_ENCRYPTED` | `not_encrypted` | No `robocap.encryption` record |
| 8003 | `ERR_MCAP_SCHEME_UNSUPPORTED` | `unsupported` | Unknown `scheme` |
| 8004 | `ERR_MCAP_KEY_RECORD_INVALID` | — | Bad `robocap_id` or `cek_wrapped_b64` |
| 8005 | `ERR_MCAP_UNCLOSED` | `unclosed` | No footer / record cut off |
| 8006 | `ERR_MCAP_CHUNK_DAMAGED` | `damaged` | Check 4 |
| 8007 | `ERR_MCAP_CHUNK_SEQUENCE` | `tampered` | Check 5 |
| 8008 | `ERR_MCAP_CHUNK_AUTH` | `tampered` | Check 6 |
| 8009 | `ERR_MCAP_INDEX_MISMATCH` | `tampered` | Check 7 |
| 8010 | `ERR_MCAP_TAIL_AUTH` | `tampered` | Checks 8 and 9 |
| 8011 | `ERR_MCAP_TAIL_MISSING` | `tampered` | Check 10 |
| 8012 | `ERR_MCAP_NO_CHUNK_DECRYPTED` | — | `skip_bad` left no chunk |

Key resolution reuses `ERR_CUSTOMER_NOT_FOUND` (1001),
`ERR_KEY_OWNERSHIP_FAILED` (2001), `ERR_CENC_CEKA_TRIAL_FAILED` (7011) and
`ERR_DEVICE_BINDING_MISMATCH` (7012).

---

# Conformance

Everything under [`../test-vectors/mcap/`](../test-vectors/mcap) is generated
by `python/scripts/generate_mcap_test_vectors.py`, which plays the device: it
writes one small recording plain and encrypted, a repaired variant and a set
of tampered copies. All fixtures open with the **public test key**
`test-vectors/keys/frodobot_123_v2/` and contain no real data.
[`test-vectors/mcap/README.md`](../test-vectors/mcap/README.md) describes the
files.

## Prove your implementation: `mcap_conformance.py`

`python/scripts/mcap_conformance.py` runs your tool once per case of
`manifest.json` and checks it. It needs only Python 3 and works for a tool in
any language; you give it your command line with placeholders:

```bash
python python/scripts/mcap_conformance.py \
    --cmd "mytool --key {key} {options} {src} {dst}"
```

| Placeholder | Filled with |
|-------------|-------------|
| `{key}` | the test private key (PKCS#8 PEM) |
| `{src}` / `{dst}` | the input fixture / the output file to write |
| `{options}` | the case's relaxations, as your flags (`--flag skip_bad=--your-flag`; defaults `--skip-bad`, `--allow-unauthenticated-tail`) |
| `{robocap_id}` | the fixtures' device id |

Per case it requires:

| Case | Your tool must |
|------|----------------|
| `"expect": "ok"` | exit 0 and write `{dst}`, a valid MCAP with the same schemas, channels, messages, attachments and metadata as the case's `plain` twin, without the robocap key/auth records (A.10 required level) |
| `"expect": "error"` | exit non-zero and leave no `{dst}`. The case's `error_class` (A.8) says why the file must be refused; your error text is not compared |

Add `--byte-exact` to also require byte-identical output (Appendix B), and
`--verification-in-stdout` to require that your tool prints the verification
level of A.9 for each ok case. The script exits 0 when every case passes.

## Debug step by step: `intermediate.json`

When a case fails with an authentication error, compare your intermediate
values with `test-vectors/mcap/intermediate.json`. For `closed.mcap` and
`repaired.mcap` it lists:

- `cek_hex` — the unwrapped CEK (check A.3: key, OAEP parameters);
- `description_records` — which records went into the digest, with their
  offset, length and SHA-256 (check A.4: selection and order);
- per chunk: `description_digest_hex` (`D_k`), `nonce_hex`, `aad_hex` (the
  full AAD), `tag_hex`, `envelope_crc32`, `plaintext_sha256` (check A.5);
- `tail`: `description_digest_hex` (`D_final`), `tags_sha256_hex`, `aad_hex`,
  `tag_hex` (check A.6), or `null` for the repaired file.

The first value that differs from yours is the step to fix. Both SDKs' test
suites recompute every one of these values, so the file stays in step with
the fixtures.

---

# Appendix A — Record layouts

From the MCAP specification (<https://mcap.dev/spec>), the fields this
document uses. `str` = u32 byte length + UTF-8 bytes; `bytes(u32)` /
`bytes(u64)` = length of that width + bytes; `map<K,V>` = u32 byte length of
the entries, then each key and value; `array<T>` = u32 byte length, then the
entries. Offsets are into the record content (after opcode and length).

| Opcode | Record | Fields, in order |
|--------|--------|------------------|
| 0x01 | Header | profile str, library str |
| 0x02 | Footer | summary_start u64, summary_offset_start u64, summary_crc u32 |
| 0x03 | Schema | id u16, name str, encoding str, data bytes(u32) |
| 0x04 | Channel | id u16, schema_id u16, topic str, message_encoding str, metadata map<str,str> |
| 0x05 | Message | channel_id u16, sequence u32, log_time u64 (content offset 6), publish_time u64, data (rest of the record) |
| 0x06 | Chunk | message_start_time u64, message_end_time u64, uncompressed_size u64, uncompressed_crc u32, compression str (content offset 28), records bytes(u64) |
| 0x07 | Message Index | channel_id u16, records array<(log_time u64, offset u64)> |
| 0x08 | Chunk Index | message_start_time u64, message_end_time u64, chunk_start_offset u64, chunk_length u64, message_index_offsets map<u16,u64>, message_index_length u64, compression str, compressed_size u64, uncompressed_size u64 |
| 0x09 | Attachment | log_time u64, create_time u64, name str, media_type str, data bytes(u64), crc u32 |
| 0x0A | Attachment Index | offset u64, length u64, log_time u64, create_time u64, data_size u64, name str, media_type str |
| 0x0B | Statistics | message_count u64, schema_count u16, channel_count u32, attachment_count u32, metadata_count u32, chunk_count u32, message_start_time u64, message_end_time u64, channel_message_counts map<u16,u64> |
| 0x0C | Metadata | name str, metadata map<str,str> |
| 0x0D | Metadata Index | offset u64, length u64, name str |
| 0x0E | Summary Offset | group_opcode u8, group_start u64, group_length u64 |
| 0x0F | Data End | data_section_crc u32 |

A Message Index entry's `offset` is relative to the start of the chunk's
(plaintext) records and points at the opcode byte of the Message record.

---

# Appendix B — Byte-identical output

Optional (A.10). The SDKs write, in this order:

1. Magic, then the input's Header record unchanged.
2. Every data-section record of the input in input order, except
   `robocap.encryption` and `robocap.auth`, with each encrypted Chunk
   replaced by a plain one: same `message_start_time` and `message_end_time`,
   `uncompressed_size` = plaintext length, `uncompressed_crc` = CRC-32 of the
   plaintext, `compression` = `""`, `records` = the plaintext. Message Index
   records follow their chunk unchanged; Schemas, Channels, Attachments and
   Metadata are copied unchanged.
3. Data End, with `data_section_crc` = CRC-32 of every output byte before it,
   from the first magic byte on.
4. The summary groups, each only if not empty, in this order:
   1. a copy of every Schema record, in output order;
   2. a copy of every Channel record, in output order;
   3. one Statistics record: `message_count` = number of Message Index
      entries; the schema, channel, attachment, metadata and chunk counts of
      the output; `message_start_time` / `message_end_time` = the smallest /
      largest log time among those entries (0 when there are none);
      `channel_message_counts` = entries per channel id, ascending by id;
   4. one Chunk Index per output chunk: its time range, output offset and
      record length; `message_index_offsets` = the output offset of each of
      its Message Index records by channel id, ascending; `message_index_length`
      = total byte length of those records; `compression` = `""`;
      `compressed_size` = `uncompressed_size` = plaintext length;
   5. one Attachment Index per Attachment: output offset and record length,
      `log_time`, `create_time`, data size, `name`, `media_type`;
   6. one Metadata Index per Metadata record: output offset and record
      length, `name`.
5. One Summary Offset per group written, in the same order:
   `group_opcode` = the opcode of the group's records, `group_start` = output
   offset of its first record, `group_length` = byte length of the group.
6. Footer: `summary_start` = offset of the first summary record,
   `summary_offset_start` = offset of the first Summary Offset record,
   `summary_crc` = CRC-32 of every byte from `summary_start` through the end
   of the Footer's `summary_offset_start` field.
7. Magic.

All CRCs are CRC-32 (IEEE 802.3, the zlib `crc32`). The plain fixtures
(`plain*.mcap`) are laid out this way; `mcap_conformance.py --byte-exact`
checks it.

---

# Reference implementations

- Python — `python/src/robocap_decryption_sdk/io/mcap_enc.py`,
  `python/src/robocap_decryption_sdk/services/decrypt_mcap.py`
- Ruby — `ruby/lib/robocap/sdk/mcap_enc.rb`, `ruby/lib/robocap/sdk/decrypt_mcap.rb`
