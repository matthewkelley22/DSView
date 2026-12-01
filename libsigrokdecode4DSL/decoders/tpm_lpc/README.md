
# LPC TPM decoder

Stack **LPC TPM** above **LPC**. Use LPC's default falling-edge sampling
for the supplied captures. Rising-edge sampling remains available.

Channel mapping: LAD0=0, LAD1=1, LAD2=2, LCLK=3, LAD3=4, LFRAME#=5,
LRESET#=6. capture1.dsl has no saved decoder mapping; use this mapping.

The decoder exposes TPM 2.0 register accesses, commands, responses,
packet bytes and warnings. It validates supported TPM 2.0 envelopes and selected
command parameters, with guarded Unseal extraction. TPM 1.2 packets are not
parsed; the TPM 2.0 BAD_TAG compatibility response is recognized. Unknown
command/response codes remain numeric.

Localities 0–4 have independent buffers. Ordinary I/O cycles are excluded
unless legacy_io is enabled. base applies only to legacy I/O mode.
The SLB 9665 datasheet excludes ordinary I/O mapping; use native TPM locality
cycles for the supplied hardware. FIFO interface-ID offsets are 0x030–0x033;
extended FIFO offsets are 0x080–0x083. Other offsets do not feed packet assembly
unless they belong to the ordinary FIFO at 0x024–0x027.
max_packet_size bounds packet buffers; its default is 65536.
Values outside 10–1048576 bytes are rejected. Invalid LPC transactions
discard buffered packets for the addressed locality; if the locality cannot
be determined, all locality buffers and pending command associations are cleared.

LPC Python output:
- ['TRANSACTION', transaction]
- ['RESET', None]

transaction contains start, cycle_type, direction, address, data, status,
and warnings. start is the raw START nibble; 5 identifies TPM locality
cycles. data is bytes in bus order. status is ok, invalid, error, aborted,
unsupported, timeout, or incomplete. At capture end, the last sampled clock
is consumed before finalization. Unfinished transactions include reason,
incomplete_field, field_nibble_count, and field_value. The latter two retain
partial addresses or data nibbles; data contains only complete bytes.
Aborted and timed-out transactions also preserve these partial-field values.
Invalid/error records retain their warnings as a reason, and unsupported START
records identify the unsupported nibble explicitly.
Sample ranges are supplied with each Python output record.
DMA and bus-master cycles remain unsupported.

SYNC timeout detection follows LPC 1.1 section 4.2.1.9: a ninth consecutive
short wait, or three consecutive undriven (1111) SYNC clocks, emits timeout
and waits for a new START. These are decoder-detected timeout conditions,
not proof that the host performed an abort. Long waits have no imposed
limit; a capture ending during a long wait produces an incomplete record.
Other reserved SYNC values produce invalid records immediately.

TPM Python output:
- ['COMMAND', packet]
- ['RESPONSE', packet]
- ['INCOMPLETE', partial_packet]
- ['EXECUTION', execution_request]
- ['EXTRA', extra_fifo_bytes]

packet contains locality, tag, size, code, name, data, and command.
command associates a response only with an undamaged complete command followed
by observed tpmGo, without an intervening invalidating boundary. Packets add
status (complete/candidate/invalid), byte_completeness=complete, framing,
burst, execution, association, ownership,
start_sample, end_sample, command_start_sample, response_available, and
response_retry. Responses also include command_cancel_requested.
Complete status requires an observed FIFO boundary and no supported structural
error. Candidate status preserves declared bytes whose start was unobserved or
recovered. Invalid status retains a structurally malformed declared packet.
Framing is observed-boundary, boundary-unknown, or recovered-header. Neither a
plausible header nor a burst word alone establishes a complete packet.
Command records have execution=unconfirmed. A subsequent EXECUTION record at
tpmGo references the original command_start_sample/command_end_sample and code
(`command`); missing or unreliable commands have None references. Its
status=execution-requested does not establish successful execution.

Response association is confirmed when commandReady, valid post-command
Expect=0, active locality at tpmGo and response completion, and valid dataAvail=1
at response start support the observed byte sequence. It is observed when only
the complete undamaged command and tpmGo are available, and unknown when no
defensible command association exists. Unknown responses have command=None.
Associated responses report execution=tpmGo-observed. These confidence levels
describe captured evidence; entirely missing traffic can remain undetectable.

Packets also include parsed: validation (valid/invalid/unsupported),
validation_reason, parameter_validation (valid/invalid/protected/unsupported),
handles, sessions, parameters, fields, and encryption flags. Valid envelopes
do not imply that every command parameter was validated. Response codes expose
the base name, full code, category, subject, and index. Unassociated successful
responses retain raw bytes with unsupported structure rather than guessing a
handle count. Error responses can be validated without a command association.

Associated Unseal responses add unseal.status: plaintext, protected, error, or
unavailable. Only plaintext includes extracted data, size, item_handle, and
observed object_provenance (None when unavailable). Plaintext requires confirmed
sequencing, success, exact parameter/session framing, and a valid 0–128-byte
outData. Either side's encrypt flag blocks plaintext extraction. Confirmed,
successful, structurally valid protected exchanges include `unseal.ciphertext`,
size, and item_handle instead of plaintext data. Ciphertext is never decrypted.
Nonces/HMACs are parsed but not cryptographically verified.
Selected object lifecycle packets expose provenance; this does not establish
a sealed object's identity or the meaning of its returned data.

The **LPC TPM: Volume Master Key (VMK)** decoded-list column displays
`Plaintext BitLocker VMK: <64 hexadecimal digits>` for a confirmed plaintext Unseal whose
entire outData matches the supported 44-byte BitLocker key structure. Its
12-byte little-endian header must be `2c0000000100000003200000`: size 44,
version 1, zero reserved field, and key method 0x2003 (VMK). The remaining
32 bytes are exposed as `unseal.bitlocker_vmk` in Python output. The annotation
spans those key bytes only. Other payloads retain their raw Unseal data without
a key annotation. The two saved Unseal exchanges match this layout.

When matching command/response session flags indicate response encryption, the
same column displays `Ciphertext (Unseal data): <hexadecimal bytes>` for a
confirmed, successful, structurally valid exchange. It includes the entire
encrypted outData and spans those bytes, excluding the TPM2B length and session
authorization. Empty encrypted data is annotated over its length field.
The encrypted BitLocker header and key cannot be separated or recognized, so
this value is identified as Unseal ciphertext rather than an extracted VMK.
Invalid, incomplete, or unconfirmed exchanges do not produce column values.
Unrecognized plaintext remains raw Unseal data; a missing BitLocker header does
not establish encryption.

This uses spi_tpm's separate VMK row as the presentation reference, with stricter
whole-payload validation instead of searching arbitrary FIFO bytes for a header.
The row title avoids "BitLocker" because DSView hides titles containing "bit"
from the decoded list by default. Recognition establishes a supported key
structure, not cryptographic verification that the key unlocks a volume.
Layout references: [libbde BDE format, FVE AES-CCM unencrypted data](https://github.com/libyal/libbde/blob/main/documentation/BitLocker%20Drive%20Encryption%20%28BDE%29%20format.asciidoc)
(version 0.0.17), and [Bordes, BitLocker, SSTIC 2011](https://www.sstic.org/media/SSTIC2011/SSTIC-actes/bitlocker/SSTIC2011-Article-bitlocker-bordes.pdf),
section 3.3, table 5 for the VMK method. Other BitLocker layouts are unsupported.

ACCESS requests do not establish ownership until a valid activeLocality read.
Release, observed loss of ownership, possible seizure, commandReady, reset, and
damaged LPC transactions invalidate affected exchanges. STS stsValid gates
Expect/dataAvail. responseRetry retains the command for a fresh response attempt,
even after complete consumption; a second response without retry cannot reuse
it. Cancellation is a request and does not discard the pending response.

Burst counts use both observed STS bytes (0x019 low, 0x01a high). A FIFO transfer
or invalidating boundary breaks an unfinished count read. Capability byte 0x015
bit 0 selects static/dynamic behavior; absent observations stay unknown. The
burst summary reports covered_bytes, outside_observed_burst_bytes,
unobserved_bytes, mode, and inconsistent_count. These byte categories sum to
the packet's observed length. Counts do not cross command/response transitions
or response availability boundaries. Static zero reads during an active burst
retain its unused guarantee. Counts guarantee no-wait transfers; zero/exhausted
counts do not forbid further handshaken transfers or discard their bytes.

Collection stops at declared size. Subsequent bytes become EXTRA, including
bytes resembling a new header, until a fresh observed boundary. EXTRA includes
kind, status=extra, data, exact byte sample bounds, original declared_size,
reason, boundary_reason, and unknown association/unconfirmed execution. Buffers
are bounded by max_packet_size; long extra runs flush in bounded pieces. A retry
after extra response reads can retain the original command. Impossible lengths
are rejected during recovery; an embedded header inside an anchored body is
ordinary payload. Unknown long layouts stay incomplete rather than guessing.

Partial packets are emitted at capture end and when reset, abort, timeout,
or status writes discard a buffered stream. They contain locality, kind
(command or response), data, status=incomplete, reason, and declared_size
(None until six header bytes have arrived). Skipped header-search bytes also
produce incomplete records and cannot restore execution confidence. Partial
records add execution=unconfirmed, association=unknown, ownership, and explicit
start_sample/end_sample. They retain the observed bytes
and their output sample range, and are separate from complete packets.

Run synthetic tests:
    python3 improvements/test_tpm_lpc.py
    python3 improvements/test_tpm_state_tracking.py
    python3 improvements/test_tpm_packets.py
    python3 improvements/test_tpm_fifo.py
    python3 improvements/test_tpm_unseal_captures.py improvements/capture6-fast.dsl improvements/capture3.dsl

See improvements/tpm_state_tracking_validation.md for register semantics,
association confidence, saved Startup evidence, and remaining hardware limits.
See improvements/tpm_packet_validation.md for parameter coverage, captured
Unseal findings, independent Go comparison, and reconstruction evidence.
See improvements/tpm_fifo_validation.md for framing status, burst accounting,
extra-byte handling, and capture byte-conservation checks.

Check saved SLB 9665 samples and the documented iCEstick rules:
    python3 improvements/test_icestick_lpc_reference.py improvements/capture3.dsl improvements/capture6-fast.dsl

The capture argument also verifies sample provenance; omit it to use only the
saved excerpts. See improvements/lpc_reconstruction_validation.md for the
comparison method, observed fields, and limits. The iCEstick comparison uses a
Python source-table model, not Verilog simulation.

Verify register boundaries and the saved locality-zero Startup exchange:
    python3 improvements/test_tpm_register_mapping.py improvements/capture6-fast.dsl

The capture argument additionally checks source samples and that all sampled
TPM STARTs in the exchange interval are represented. See
improvements/tpm_register_mapping_validation.md for specification revisions,
observed register behavior, and hardware coverage limits.

Locate additional verification candidates in supplied captures:
    python3 improvements/inspect_lpc_capture.py improvements/capture3.dsl --output /tmp/lpc-candidates.json

This locator uses the current decoder. Its counts and absent candidates are
search aids, not independent protocol evidence. Verify selected raw excerpts
before using them as fixtures or claiming hardware coverage.

After building DSView, run native regressions:
    python3 libsigrokdecode4DSL/tests/test_wait_snapshot.py
    python3 libsigrokdecode4DSL/tests/test_lpc_tpm_pipeline.py

Native pipeline tests exercise the actual LPC and stacked TPM decoders,
both clock edges, multiple chunk sizes, every I/O and firmware field at
capture end, truncated headers/bodies, malformed TAR/SYNC, timeout, abort,
reset, and recovery. They compare native output with the Python shim and
assert expected statuses and packet bytes independently.

Replay all supplied captures:
    python3 improvements/test_tpm_lpc.py improvements/capture*.dsl

Replay uses the Python standard library and a minimal sigrokdecode API
shim. It tests the Python decoder wait loop, not the native library or GUI.
Its channel mapping is specific to these supplied version-3 DSL files.

capture1 begins mid-communication. The 100 MHz captures also contain
later damaged transactions. Warnings remain visible, and resynchronizing
does not recover missing bytes. The existing CSV uses the old LPC decoder
and is not a ground-truth reference.

References:
- https://www.intel.la/content/dam/www/program/design/us/en/documents/low-pin-count-interface-specification.pdf
- https://trustedcomputinggroup.org/wp-content/uploads/PC-Client-Specific-Platform-TPM-Profile-for-TPM-2p0-Version-1p06_pub.pdf
- https://github.com/tpm2-software/tpm2-tss/blob/master/include/tss2/tss2_tpm2_types.h

CMake already installs the decoder directory recursively. Reinstall or copy
the updated decoder directories into DSView's active decoder directory,
restart DSView, and stack LPC TPM above LPC.
