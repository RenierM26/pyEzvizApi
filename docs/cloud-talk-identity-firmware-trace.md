# Selected-camera identity: retained H9c firmware trace

## Result and scope

**No vendor-issued selected-camera binding was recovered from this archive.**
The DAV container is decoded and its member table verified; the application
that could implement device certificate provisioning is an opaque
`ezapp_secure` payload, not a readable ELF. The readable security wrapper
delegates decryption to components **absent from the archive's member table**.
This is a precise artifact blocker, not evidence that the camera lacks DTLS.

Investigation started at SDK `b9ec096`. Only this new document is owned by
this investigation. Inspection was offline, using host parsers/disassemblers,
not execution/emulation of vendor binaries, flashing, device/account calls,
or network access. No private-key contents, credentials or device secrets
were printed or individually extracted. Vendor-only identity remains the
requirement; no independent enrollment or first-seen pin is substituted.

## 1. Container identity and verified extraction boundary

Retained input:
`../private-tools/ezviz-h9c-firmware/CS-H9c-R100-8G55WKFL.dav`

- Size: **19,848,368 bytes**.
- SHA-256: `0345f0aea5cde9ee2bb069575c64d4dab200b3efb250c7f17843de2d8ed1fcb6`.
- Raw first four bytes: `e9 9a f7 b6`; a generic DOS/COM identification is
  misleading. Header-only positional XOR decoding yields `SWKH`.
- Decoded header length: `0xb6c`; member count: **65**.
- Member table begins at `0x40`, with 44-byte records:
  `char name[32]; uint32_le offset, size, byte_sum`.
- All **65** members pass their stored additive byte sums. Their ranges are
  contiguous from `0xb6c` through `0x12edbb0`, with no overlap or
  out-of-bounds range. A separate **256-byte trailer** ends at `0x12edcb0`.
  Its purpose is not established; length alone is not proof of a signature.
  These byte sums and CRCs check structure/corruption, not authenticity; no
  vendor firmware signature was verified.
- Payload members are taken from the **raw** archive at those offsets.
  Applying the header mask to payloads corrupts them.

Private scratch:
`../.tmp/openclaw-spikes/ezviz-talk-cloud/identity-firmware/`.
Its `audit_dav.py` reproduces the bounded header decode, validates the input
hash and every member, and inspects only public CA metadata. The mask in that
parser is container obfuscation, not a device credential. No third-party
extractor binary or downloader was run. Existing ARM disassembly helpers
required a different PLT resolver for this ELF; call labels below were
resolved via actual ARM PLT instructions and relocation GOT targets, not
assumed uniform PLT indexing.

| Member | Raw archive offset | Bytes | Observation |
| --- | --- | --- | --- |
| `certs.tar.gz` | `0x49296` | 2,248 | Readable tar metadata and public CA |
| `enc_publickey.txt` | `0x4c4ce` | 174 | Public-key file; no demonstrated device identity association |
| `ezapp_secure` | `0x4ebe8` | 4,936,960 | Opaque, non-ELF application payload |
| `filelist.enc.bin` | `0x5d7258` | 5,376 | Opaque file-list payload |
| `initrun.sh` | `0x65d2d0` | 5,288 | Readable startup script; not executed |
| `libsys.so` | `0x82d68e` | 233,964 | ARM32 little-endian security wrappers |
| `uImage` | `0xe1ec70` | 5,041,984 | Valid outer header; opaque payload |

`ezapp_secure` SHA-256:
`c37c8f2f7d90bb2e6e912beb7c41827b3eaa4bd0bff602283e7fb287d845c606`.

The opaque application is 16-byte aligned, with byte entropy approximately
7.9967 bits/byte. The kernel payload is approximately 8.0000 bits/byte.
These measurements alone do not identify a cipher or prove encryption.
The uImage header declares an uncompressed Linux/ARM kernel payload, but
that payload is not recognizable as the ordinary ARM zImage header.
Both its **header and payload CRC32 pass** when the payload is bounded to
its table-declared length (excluding the DAV's separate 256-byte trailer).
The DAV additive checksum for the whole member also passes.
An incidental gzip signature does not decompress (invalid header flags).
Do not call this a successfully extracted root filesystem, nor infer a
decryption key or secure-boot scheme from entropy.

The uImage timestamp is `2024-04-02T08:03:22Z`. This is header metadata,
not proof of application build time, installed device version or support for
the app's newer 2026 device CA hierarchy.

## 2. What the public certificate actually establishes

The certificate archive lists a directory and three files:
`certs/cacert.pem`, `certs/servkey.pem`, and `certs/cakey.pem`.
Only `cacert.pem` was opened for public X.509 inspection; key-file contents
were not inspected or exported.

The public certificate has:

- Subject and issuer: `OU=IP Camera, CN=Product Root CA`.
- Validity: 2012-08-06 through 2022-08-04.
- Basic constraints: `CA:TRUE`.
- SHA-256 fingerprint:
  `726dafa7bbc22df34b7061c220d0280717aa6849718a2e7c3e5f78468bc8cafd`.

This is a **root**, not a camera leaf. It is not the
`EZVIZ Private Root CA V1` / `EZVIZ Intermediate CA 01` hierarchy recovered
from the newer Android app. No device serial/SAN issuance contract follows
from this old root, the filenames, or the presence of a public key file.
The inspected `initrun.sh` startup script would unpack `certs.tar.gz` to
`/home`; it was not executed. That startup action alone does not connect
the certificate to the device E2E DTLS implementation.

## 3. Exact missing loader components

All addresses in this section are ELF virtual instruction addresses in
`libsys.so`, GNU Build ID `501dbd69c937efdb3a143e7ce57dc760af3476c9`,
SHA-256 `5fc285083be87d60e438172fbd8a1d79a0d4a4fb452b2f88da916f9e6ca0a7b0`.
These are Thumb functions; ELF symbol values carry the low Thumb bit.

| Function | Address-backed static evidence |
| --- | --- |
| `get_decrypt_file` (`0x24ac0`) | Loads `/usr/sbin/ezviz_toolbox` at `0x24af6`; checks existence with `access` at `0x24afa`; loads subcommand `ez_sec_dec` at `0x24b08`; formats `%s %s %s %s` at `0x24b1c`; calls local executor at `0x24b26` |
| `check_file_signed` (`0x24be8`) | Same external tool; loads `ez_sec_cksign` at `0x24c30`; formatter `0x24c44`; executor `0x24c4e` |
| `decrypt_boot_params` (`0x24d10`) | Same external tool; loads `ez_sec_decsecbin` at `0x24d8e`; formatter `0x24da2`; executor `0x24dac` |
| Local command executor (`0x2496c`) | Calls `system` at `0x24982`; this call was **disassembled, never invoked** |
| `init_cipher` (`0x24f70`) | Loads `/lib/libeztools.so` at `0x24f80`; `dlopen` at `0x24f8c`; looks up `ez_simple_crypto` using `dlsym` at `0x24fa4` |
| `cipher_crypt` (`0x24e38`) | Invokes the registered callback indirectly at `0x24e8e`; its caller-side wrapper is not the cipher implementation |

Neither `ezviz_toolbox` nor `libeztools.so` is among the 65 members.
No plaintext `ezapp` or root-filesystem member is present in that table.
The startup script ends by running `/home/dav/ezapp`, but does not itself
supply the missing transformation from `ezapp_secure` to that executable.
This makes the missing pre-application loader/root filesystem a concrete
next artifact, rather than a reason to execute the updater on a camera.

The readable libraries inspected did not yield a CSR/leaf provisioning
schema or a selected-device DTLS exporter/KMS proof. `libezviz_ssc37x8627.so`
has mbedTLS **AES** exports for model decryption; a substring hit for
“dtls” inside “mbedtls” is not evidence of a DTLS server. This negative result
is bounded to the readable members, not the inaccessible application.

## 4. Required evidence and implementation decision

To continue this **offline** firmware route, obtain a matching, shareable
plaintext `ezapp`, or the matching base root filesystem containing
`/usr/sbin/ezviz_toolbox` and `/lib/libeztools.so` for static analysis.
Do not request private device partitions, OTP contents or runtime secrets.
Availability of those loaders would enable investigation; it does not
guarantee offline decryption or certificate issuance evidence.

To implement vendor-only selected-camera authentication, the ultimate
prerequisite remains either:

1. The actual device certificate issuance contract: a vendor-controlled
   signed field identifying the selected resource, its encoding and
   device/hub/channel semantics, together with applicable validation rules; or
2. A vendor-authenticated selected-device-to-leaf/SPKI mapping, or a proven
   vendor protocol assertion binding that selected identity to this exact
   DTLS handshake/key.

A device-generated CSR field alone is not proof that the CA authenticates
that field; provisioning/enrollment authorization must also be established.
Firmware update signature verification (`check_file_signed`) authenticates
an update artifact, **not** a remote camera's DTLS identity. The old bundled
CA and unassociated public-key file cannot fill that gap.

Consequently no guessed CN/SAN convention, static public-key pin, TOFU
enrollment, or success-reply check should be added as a substitute. No identity
verifier is implemented here. [The native identity trace](cloud-talk-peer-identity.md)
identifies an insertion point for a proposed pre-export gate, not an existing
verifier. Any future implementation must reject absent or mismatched vendor
identity evidence before export; live Talk remains disabled. This archive adds
a verified extraction boundary and exact missing artifacts, but does not
supply the vendor-issued identity solution.
