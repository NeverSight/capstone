# Capstone Architecture overview

## Architecture of Capstone

TODO

## Architecture of a Module

An architecture module is split into two components.

1. The disassembler logic, which decodes bytes to instructions.
2. The mapping logic, which maps the result from component 1 to
a Capstone internal representation and adds additional detail.

### Component 1 - Disassembler logic

The disassembler logic consists exclusively of code from LLVM.
It uses:

- Generated state machines, enums and the like for instruction decoding.
- Handwritten disassembler logic for decoding instruction operands
and controlling the decoding procedure.

### Direct decoder generation

ARM, AArch64, ARC, RISC-V, LoongArch, SPARC, PowerPC, MIPS, SystemZ, TriCore and Xtensa lower their
generated decoder state machines to C branches with
`suite/synctools/fixed_len_decoder.py`.
The existing LLVM tables
remain the instruction authority. Lowering preserves field extraction,
predicate order, soft failures, operand decoder calls and incomplete-decode
rollback. A mismatch-only filter chain becomes a switch only when no other
control-flow edge enters its interior. Operand decoding and mapping are shared
with the original interpreter; text, detail and scan use the same decoder.

Run the generator after updating these architectures; `--check` verifies the
derived files and runs in the unit suite. Generation validates decoder input types, byte offsets,
ULEB128 widths and every branch target. It refuses a changed interpreter body
until its semantics have been reviewed. Auto-Sync adds the derived include after
the original table include. Unrecognized table pointers retain the interpreter.
This trades additional machine code for removal of repeated bytecode dispatch
and runtime decoding of table parameters, without changing the public API.
The generator records encoded table widths separately from helper suffixes
and C input widths. PowerPC's 32-bit and prefixed 64-bit tables both use the
64-bit `_4` helper input; MIPS halfwords use a 32-bit input, and NanoMIPS
48-bit words use the 64-bit `_8` input. SystemZ's 16-, 32- and 48-bit tables
all use the 64-bit `_8` input. Xtensa uses its generated 64-bit `_3` helper
for every table, regardless of encoded width; the translator selects that
same helper at its call sites. The wrappers retain those exact types
and the original reader, table-selection order and fallback interpreter.
ARC's 48- and 64-bit tables share the 64-bit `_8` helper. Its 16- and
32-bit readers and the long-instruction attempt before short-form fallback
remain unchanged. GCC 11 retains the ARC interpreter: direct lowering
regresses MIPS scan throughput in the combined library on that compiler.
Other qualified compiler profiles use the generated branches.
TriCore-only builds check the instruction width bit before entering the short
tables: both primary filter chains reject odd values without touching
instruction state. Version-specific and long-table fallback order is
unchanged. The decoder table regression checks this admission contract.
TriCore direct lowering and width admission are selected together only
for TriCore-only builds. Mixed-backend builds retain the interpreter
and their existing code layout.

ARM, AArch64 and RISC-V define their feature queries in the existing
disassembler extension headers. Constant feature numbers can then fold into
mode-bit checks at decoder and printer call sites. Each extension source emits
the external definition from that same body; the enabled-feature policy and
mode changes remain unchanged. The RISC-V extension header owns its generated
feature enum include, including after Auto-Sync regeneration.

The six-architecture Linux x86-64 static Release build with Clang 18 and
GNU ld reuses the dedicated RISC-V scanner's generated unconditional
32-bit instruction rows and its compressed instruction reader. The option
wrapper selects the scanner when text and detail are disabled and the mode
uses little-endian, non-E encodings. The compressed reader applies the same
mode, extension and operand checks as in a RISC-V-only build. Changing the
options selects the appropriate decoder before the next instruction. The
normal callback handles formatted and detailed requests and scan misses.

The compressed scan uses a mode-specific opcode table for forms whose register
or immediate constraint fits one field mask. The combined register and
immediate forms retain their individual checks. A missing row or failed
constraint goes to the same canonical decoder, which handles extension
precedence, reserved encodings and detail output.

Regenerate `RISCVGenDirectDecoder.inc` with
`suite/synctools/fixed_len_decoder.py` after editing the canonical feature
or operand tables. The scan code and table occupy their own ELF section
to preserve existing decoder addresses.

The same mixed build selects a small ARM A32 decoder when text and
detail are disabled and the mode selects little-endian ARM. It reuses
the existing immediate and branch opcode rules. Other instructions
use the ordinary ARM decoder, including its soft-failure handling.
The option wrapper restores the ordinary callback before selecting
full ARM detail. The accelerated decoder and its constants have a
separate ELF section.

The mixed build also reads common little-endian Thumb-16 immediates,
load and store forms and unconditional branches when text and detail
are disabled. The decoder keeps an active IT or VPT block on the regular
path so the predicate state and soft-failure behavior are preserved.
Thumb code and constants occupy a separate ELF section after the
existing scan and printer sections, which keeps the A32 scan in place.

The bare VEX2 PE32 AT&T writer also handles VPAVGW and VPSUBB. Its
generated record holds the instruction ID, mnemonic, widths and access
flags for each vector width. The generator checks the register and
memory forms against the canonical decoder before the writer shares a
record. The existing address reader supplies the memory operand.

The PE32 AT&T iterator also emits fixed records for bare VEX3 VPALIGNR,
VPSHUFB and VPMINUW. These records come from
`suite/synctools/x86_vector_output.cpp --att32-vex3-lanes`. The reader
requires a supported prefix and the complete ModR/M, SIB, displacement
and immediate before writing the instruction. It preserves AT&T operand
order, access flags and widths. The ordinary decoder handles the remaining
encodings. The AT&T writer and its table occupy a separate ELF section
in the six-architecture Linux x86-64 static Release build.

The six-architecture Linux x86-64 static Release build selects a
MIPS pre-R6 scan callback when text and detail are disabled. It supports
the standard MIPS32, MIPS64 and R2 modes in either byte order. A short
primary-opcode table returns the public ID and byte length when all low
bits belong to the admitted operands. The scan callback shares the MIPS
record reset so a reused cache cannot retain a prior alias. Other words
retain the ordinary MIPS decoder. Mode, text and detail options update the callback, and the
new reader and its constants occupy a separate ELF section.

In that mixed build the MIPS printer walks the real operands with its
stream closed only for a real-detail request. Alias detail uses the
visible printing pass, and ordinary text output skips the closed pass.
The visible pass continues to select aliases and format operands.

MIPS16 physical forms omitted or misdescribed by the imported compiler tables
are corrected in `Mips16DisassemblerExtension.h`. Immediate shifts distinguish
the short zero field (eight bits) from the extended count in prefix bits 10:6;
reserved prefix/suffix fields are rejected. NEG and multiply reuse the existing
operand and implicit HI/LO mapping. `unit_mips16_shifts_hilo` checks both byte
orders, compact register banks, complete shift ranges, physical truncation,
and reserved fields in normal and DIET builds. Operand access, groups and
implicit writes are checked only in the normal build.

### Operand postprocessing

MIPS16 immediate widths, scaling and branch bases are corrected in the owning
operand callbacks in `MipsDisassembler.c`. Extended I8 forms are selected before
the imported table because its shift patterns overlap that major opcode.
`MipsInstPrinter.c` routes T-register branches through the same absolute-target
printer as other branches; `MipsMapping.c` supplies their relative-branch group.
MIPS16 text and detail share its target calculation, including 32-bit address
wraparound; 64-bit MIPS16 retains the full target width.
These handwritten corrections must be retained during Auto-Sync translation.
The native MIPS16 tests cover both byte orders, both decode APIs, output options,
signed/unsigned boundaries, truncated prefixes and reserved I8 suffix fields.
`Mips16DisassemblerExtension.h` selects physical widths (EXTEND and JAL/JALX
are four bytes), and supplies the base/stack/PC memory, address, full-register
MOVE and register/direct call forms missing from the compiler tables. It uses
ordinary opcode descriptors with explicit operands and projects the encoding
group to MIPS16. PC-relative memory retains a PC base plus signed/scaled offset;
execution-context handling of a delay-slot PC belongs to the consumer.
Direct-call text and detail share the region calculation from the end of the
four-byte instruction. The extension is included after the generated decoder
and byte readers; preserve that include and the MIPS16 dispatch on Auto-Sync.
`unit_mips16_memory_calls` covers canonical operands and poisoned iterator reuse.
MIPS16 SAVE/RESTORE use the existing private frame opcodes with handwritten
mapping and printing in `MipsMapping.c`; compiler pseudo descriptors have no
physical operands. Incoming argument registers precede the frame-size immediate,
static registers follow it, and SP is an implicit read/write. The extended zero
frame differs from the short zero frame. Reserved aregs 15 is rejected before
producing operands. `unit_mips16_frames` covers field combinations, both output
APIs, byte orders and detail modes, including DIET.
MIPS16e2 integer and memory EXTEND forms are selected before overlapping old
patterns. `Mips16E2Encodings.inc` owns immediate/GP-memory selectors and T-move
spellings. Public MOVZ/MOVN IDs retain all three semantic register operands;
the T-register variants print the physical two-operand MOVTZ/MOVTN spellings,
with no Capstone alias ID or alternate alias-detail layout.
Merge loads and conditional/bitfield destinations carry read/write access,
whereas merge-store memory is write-only. `unit_mips16e2` checks independent
GNU encodings, all compact move fields, bitfield bounds, reserved bits, physical
truncations, both APIs, output modes, syntax options and poisoned detail reuse.
EHB and all 32 SYNC stypes retain their exact EXTEND encoding, immediate detail
and lack of GPR effects; malformed reserved fields remain rejected.
As with other Capstone features, decoding does not attest an image's ASE flags;
consumers must enforce the selected machine profile.
MIPS detail initialization clears the whole active detail once (INVALID is zero).
The second alias print in DETAIL_REAL must not append memory operands: both
operand callbacks and memory-group bookkeeping honor `fillDetailOps`.

The generated instruction descriptors hold no pointers. TableGen writes a row as
an operand count and the address of its operand list; the load address then has
to be added to every row when a position-independent program or library starts,
which writes to all of these pages. `suite/synctools/instr_desc_rows.py` rewrites
the rows of every `*GenInstrInfo.inc` to `MCInstrDescRow`, an operand count and
the list's index in `OperandInfo`, the array that follows the rows.
`MCInstrDesc_get` returns the count and the address as before, by value. Run the
script after updating the descriptors, before the projections below. It checks
the table layout, the reverse opcode order and the value ranges; `--check`
reports files that still need it.

AArch64 projects descriptor requirements with
`suite/synctools/aarch64_postprocess.py`. Per-opcode flags skip implicit operand
insertion and tied-operand traversals only when those traversals perform no
writes. Instructions requiring them keep the original helpers, including on
decode failure; decoding, legality checks and operand order are unchanged.

Run the generator after updating AArch64 descriptors or translating its decoder.
It regenerates `AArch64GenPostprocess.inc` and reapplies the two local guards.
`--check` verifies both outputs and rejects changes to the owning helper bodies
until their skip conditions are reviewed. The native unit check evaluates all
descriptors with the actual enum and constraint definitions.

ARM and RISC-V similarly project tied-operand requirements with
`suite/synctools/operand_writeback.py`. Opcodes without tied operands skip the
writeback descriptor traversal; flagged opcodes retain the owning helper,
including its existing invocation after failed decoding. Native tests compare
every projected flag with the actual descriptor objects. The AArch64 generator
shares the writeback helper audit, so a helper change has one review boundary.

The MIPS16e2 extension also decodes LL/SC, RDHWR and DI/EI. SC retains a tied
read/write GPR and write-only memory. RDHWR exposes the hardware-register number
as an immediate, not a GPR or the imported HWR29-only register class; its explicit
selector is zero. This is encoding support, not privilege/implementation
admission. The hand-written mapping hooks survive regeneration.

The e2 extension also covers DMT/EMT/DVPE/EVPE and CACHE/PREF. MT result
omission and DIET detail agree; nonzero reserved result fields still reject.
CACHE/PREF preserve the five-bit operation/hint and signed nine-bit byte offset,
including reserved prefix-bit checks. This does not assert executable cache or
thread-scheduling semantics. Unit tests cover both APIs, byte orders, options,
all cache offsets/hints/base registers, and MT result fields.

### Component 2 - Mapping logic

The mapping component has three different task:

1. Serving as programmable interface for the Capstone core to the LLVM code.
2. Mapping LLVM decoded instructions to a Capstone instruction.
3. Adding additional detail to the Capstone instructions
(e.g. operand `read/write` attributes etc.).

Register-list builders use the shared `arr_exist_inline` loop in `utils.h`.
The external `arr_exist` entry point delegates to that same implementation;
standalone register queries retain their existing external calls. Queries keep
their unsigned width and empty lists require no array access. Architecture
mapping functions still own insertion order and duplicate handling.

x86 register-access queries copy implicit reads before writes. They copy
pairs from the end of each active list and assign a remaining first entry
directly. The common one- and two-write cases use fixed-size copies.
With both implicit lists empty, a leading register needs no duplicate check.
A leading memory operand without a segment or index contributes at most
one base read. Both cases advance the operand pointer and reduce the number
left to visit. The regular loop handles all other operands, including complex
addresses in the first position. It checks explicit registers, bases and
indices against the corresponding output list before appending them. Segment
reads are appended without this check. Insertion order and unused output
entries are unchanged.

RISC-V's generated instruction mapping includes every opcode in order, including
pseudo instructions. `RISCV_get_insn_id` indexes that original table directly;
its unit test checks the dense ordering and compares every 16-bit input against
the generic cache lookup. The input's existing 16-bit conversion, out-of-range
ID preservation, implicit details and handle/cache initialization are unchanged.

In non-DIET builds, RISC-V privilege groups are assigned from the decoded opcode
and, for CSR accesses, the CSR address's minimum-privilege bits. Group construction happens
before the public instruction bytes are copied, so it must not inspect that
output buffer. ECALL, EBREAK, WRS, MOP and user-CSR accesses remain unprivileged.
This static classification does not predict traps controlled by runtime state.
The architectural rules come from the RISC-V privileged instruction listings,
CSR address mapping, and debug DRET definition. DIET keeps its existing empty
group metadata and unsupported public group-query behavior.

The six-architecture Linux x86-64 static Release build with Clang 18 and
GNU ld writes the first two generated RISC-V groups directly in source
order, with a duplicate check on the second entry. Any remaining groups
use the shared deduplicating append up to the row's first zero or end.
The separately compiled privilege classification still uses the decoded
opcode and CSR rules, before appending interrupt, call, and return groups.

The handwritten x86 mapping boundary corrects legacy exchange and BOUND
metadata in both full and reduced builds. BOUND reads its index and bounds
without writing registers or EFLAGS. XADD writes EFLAGS; CMPXCHG destinations are
read/write, including the write cycle on a failed memory comparison.
CMPXCHG8B/16B read both comparison and replacement register pairs and may
write the comparison pair and EFLAGS. These rules live in `X86_get_insn_id`
and `X86_get_op_access`, so regenerating the imported tables cannot remove them.

Full AArch64, ARM, Mips, PPC and RISC-V builds share identical operand rows.
Each opcode indexes a complete `map_insn_ops` record. Sharing accounts for
every operand's type, access flags and ordered data types, including the
terminator. Tied-operand access is resolved on the decoded instruction.
Regenerate the row pools and opcode indices from the original mapping tables
with `python3 suite/synctools/mapping_diet_types.py`.

For AArch64, ARM, Alpha, ARC, Mips, PPC, Sparc, LoongArch, and RISC-V, DIET retains
the operand type classifications used to construct architectural operands,
including memory components and AArch64 bound operands. Its compact
rows in `*GenCSMappingInsnOpDiet.inc` are projections of the checked-in full
`*GenCSMappingInsnOp.inc` tables, not independent ISA descriptions. Run
`python3 suite/synctools/mapping_diet_types.py` after changing those tables,
`*GenInstrInfo.inc` opcode enums, common operand type values, or the mapping
capacities in `Mapping.h`. `--check`
validates every opcode name/index, type expression, row extent and zero sentinel,
and rejects stale output. Equal padded type rows share a uint16-indexed entry.
Only DIET includes the projection; full builds keep the original mapping tables
and access path. Access metadata and data-type lists remain omitted in DIET.
The private x86 feature printers validate decoded register IDs independently of
the public register-name API, which intentionally returns no names in DIET.
Lack of a printable name must not reject a valid feature instruction or route its
private opcode into an unrelated generated instruction table.
These checks establish that the compact table preserves its source's numeric
operand classifications and opcode alignment. They do not validate ISA semantics
or replace decoder and architectural-detail regression tests.

AArch64 records post-index addressing while constructing its operands: a
separate immediate after a writeback base, or a post-increment register operand,
identifies the update. It does not recover this semantic flag by searching
printed assembly, which is absent in DIET and may use different register names.
The fixed-offset LRCPC3 pre/post-index forms encode their displacement in the
opcode rather than an immediate operand. Their detail completion supplies the
fixed displacement and post-index flag; tied-operand metadata still owns
writeback detection.

### Instruction representation

There exist two structs which represent an instruction:

- `MCInst`: The LLVM representation of an instruction.
- `cs_insn`: The Capstone representation of an instruction.

The `MCInst` is used by the disassembler component for storing the decoded instruction.
The mapping component on the other hand, uses the `MCInst` to populate the `cs_insn`.

Hot opcode accessors, operand predicates and checked append operations are defined
in `MCInst.h` for inlining. `MCInst.c` emits the same bodies as external functions,
preserving their symbols. The shared assertion policy lives in `cs_assert.h`;
operand capacity remains defined by `MAX_MC_OPS` in `MCInst.h`.
Register and immediate predicates retain the checks of both existing operand tags.

The private full x86 path uses `MCInst_InitX86` to initialize common and x86
metadata and the default first operand, leaving the other operand slots for
the decoder's append helpers. Those helpers set both operand tags and the
complete value; translation and feature decoders construct each operand before
the printers read it. Readers must honor the constructed operand count. This
path does not read tied-operand indices or EVM, WASM and HPPA payloads, so their
storage remains untouched. Any new use must establish the needed defaults.

The shared `MCInst_InitStorage` establishes all zero-valued defaults together,
then sets tied indices and the architecture's dialect without repeating the
zero writes. `MCInst_Init` still clears the complete object for other callers.
Public instruction/detail arrays retain their existing clearing and
callback-visible state. These choices do not change decoding or legality checks.

The six-backend Linux x86-64 static Release iterator build with Clang 18 and
GNU ld uses the first-slot initializer for ARM, AArch64, MIPS, PowerPC and
RISC-V. These decoders construct each active operand before reading it.
This is a property of that exact backend set, not a default for new backends.

In a PowerPC-only build, the decoder initializes the first operand and the
internal metadata. It constructs the remaining operands as it appends them.
Printers and detail mapping read the constructed operand count.

The private RISC-V printer temporary for uncompressed instructions uses the
same metadata initializer without clearing unused operand slots. The generated
uncompressor constructs every operand before the alias matcher, printer or
detail mapper reads it. Its existing feature and operand predicates still
decide whether to use the temporary. During Auto-Sync, retain this
Capstone-specific initialization in the `RISCV_LLVM_printInstruction` node
through the Differ workflow; generated uncompression tables are unchanged.

The `cs_insn` is meant to be used by the Capstone core.
It is distinct from the `MCInst`. It uses different instruction identifiers, other operand representation
and holds more details about an instruction.

For x86 with both text and detail disabled, the core uses a compact result
containing the validated internal opcode, optional public opcode, length and
pseudo-opcode adjustment. Proven scalar terminals fill this result directly.
The generic and source-extension fallback owns its own `MCInst`, initializes
only opcode/count state and context, and validates operands without storing
them. Existing decoder entries retain their raw and `MCInst` contracts. Text
or detail output retains full operand construction. Memory validation and
construction share one implementation specialized for the two store policies.

The core selects the scan policy for each instruction before any detail
allocation. No allocation or callback intervenes after a scan selection; other
selections call the normal backend with its live options and initialized
`MCInst` metadata, even if an allocation callback changes those options. Full decoding
and printing own their temporary objects in a separate function. Public ID
mapping, byte copying, aliases, pseudo-opcode adjustments and cursor updates
remain owned by the shared core helpers in `cs_disasm_internal.h`. When x86 is
enabled, its decoder translation unit instantiates the iterator core from that header
beside the inline scan decoder. Otherwise `cs.c` instantiates it. Each public
entry delegates to that same inline core.
This allows the compiler to combine scan and output state without link-time
optimization, an extra dispatch boundary or duplicate iterator policies.
Input validation and option selection retain their original order.
On Clang targets supporting `preserve_most` (AArch64 and x86-64), private
scan, feature-check, mapping and full-output calls preserve additional registers.
This lets the iterator retain its context across those calls with fewer entry
and exit saves. The public API and callback calling conventions stay unchanged;
other compilers use the ordinary internal calling convention. The shared core
owns skip-data handling in an outlined helper, with detail hiding and restoration
remaining around the entire decode and callback operation.
For an unprefixed two-byte VEX header, public iteration inlines the existing
VEX reader with a constant C5 prefix after source-feature selection. Its shared
operand, reserved-field and truncation checks remain in that reader; admission
misses use the original fallback.
Ordinary generated C4 headers try that same reader before materializing an
`MCInst`. The adapter still runs first, and the existing feature-family check
excludes source-owned extensions before this shortcut. Admission misses enter
the generic helper with the same decoding and output rules.
The shared `copy_insn_bytes` helper owns byte-count normalization and copying
for text and no-text output. Generic copies retain the last bytes of an
instruction, bounded by the public byte-array capacity. Constant-size head and
tail copies stay within that exact extent; the current 24-byte capacity needs
at most two 16-byte chunks. The unused output tail remains untouched.
Successful compact x86 results consume at most 15 bytes. The public iterator
uses that validated bound to omit generic truncation, large-copy dispatch and
a redundant size write. Allocated output, full decoding and other architectures
use the same helper with the generic capacity bound. Opcode overrides,
postprinting and cursor updates retain their order.
On GNU-compatible compilers, scan entries and their
hot prefix, public-terminal and VEX tables have explicit 128-byte alignment so
nearby cold-code changes do not move them to different alignment offsets.
The private `X86_scanBatch` entry keeps the bounded classification loop in the
same translation unit. It uses the same decoder, checked ID mapping, aliases
and pseudo-opcode adjustment as `cs_disasm_iter`, returning owned ID/length
records without writing unused instruction bytes or text. It accepts only
x86 handles with text, detail and skip-data disabled, stops before an invalid
instruction, and retains no input or output pointer. Ordinary public decode
APIs retain their existing outputs. After source-owned VEX extensions decline
an encoding, the fallback tries the generated compact VEX reader before the
generic operand path. The source extension dispatcher selects disjoint VEX
map/opcode families before invoking their handlers, avoiding repeated scans
through unrelated families. This selection stays in the cold extension path;
each handler retains prefix, operand and truncation validation.
The private `X86_scanCallTarget` query uses the ordinary raw decoder and only
projects a direct near CALL's target. Immediate sign extension is shared with
operand translation, and absolute target calculation is shared with both
printers. It avoids constructing `MCInst`/`cs_insn` operands or changing handle
options when a batch consumer needs one call target. It does not change the
classification loop or the public text/detail contract.
Batch decoding retains its existing entry and allocation behavior. Skip-data
callbacks can change options for the next instruction; common iterator helpers
hide and restore the detail pointer around decoding and callback execution.

The x86 string operand printers treat every nonzero detail flag set as
active. Their memory state spans the index-register printer and advances the
operand count once per memory operand. Intel, MASM and AT&T therefore keep
memory types, addressing and access metadata when detail flags are combined.

Without detail, the x86 mapping layer exposes its existing checked public-ID
lookup as a private inline helper shared by the mapper and both core decode
APIs. Cached holes preserve the current ID. Out-of-range IDs, unavailable
caches and detailed output retain the original mapping callback. The range
check precedes cache access, so source-owned extension IDs return promptly to
their existing mapper. Printer aliases and pseudo-opcode adjustments still
follow mapping at their original core locations.

The x86 extension selector is inlined at the decoder entry. It retains the
mode-dependent prefix and opcode filters in `X86FeatureExtension.h`, and only
calls the extension decoders for a possible match. EVEX normalization and its
scratch buffer live in a separate helper; ordinary instructions enter the
generated decoder directly. Both routes retain operand validation and
translation, including immediate-dependent opcode selection.

The mixed Linux x86-64 Clang 18 Release static build bypasses EVEX
normalization for complete, ordinary, unprefixed 64-bit encodings. The
small opcode bitset admits only forms whose bytes can go straight to the
canonical decoder. The opcode families used by the LL normalization and
the prefix bits used by APX remain on the normalizing path. Changes to
those rules must keep the bitset conservative. The dispatcher and bitset
occupy an isolated ELF section.

Extension dispatch groups handlers by the selected legacy/VEX escape and EVEX
map, retaining handler precedence within each map. A new source-owned encoding
must be routed to its handler here as well as validated by that handler. The
legacy pointer-load ambiguity, duplicate-prefix policy and reserved-map-4
rejection remain ahead of fallback to the generated decoder.

On x86-64 and AArch64 ELF hosts with GCC-compatible section attributes,
a small entry rejects ordinary, complete, unprefixed EVEX encodings using a
map/opcode bitset before constructing the extension decoder's working state. The entry
and its constant table occupy separate sections to preserve the layout of
existing code and tables. A new source-owned EVEX encoding in maps 1 through
3 must also be admitted by `evex_feature_maps` in `X86Mapping.c`. The full
decoder still owns legality and handler precedence; prefixed, short and
non-64-bit inputs retain that decoder. Other host targets retain the original
entry and table layout.

On these ELF hosts, full userspace builds have a separate
raw-scan entry for unprefixed, unmasked EVEX register forms already owned by
the vector output generator. A byte-sized opcode index selects a compact
map/length/ID plan; W and vector length select the canonical public ID.
The shared prefix predicate and extract-source checks retain reserved-field
validation, and immediate forms require their final byte before admission.
The plain register generator also probes the trailing control byte for
EVEX map 1 opcode C6 (VSHUFPS/VSHUFPD). It verifies each vector length,
register tuple and all 256 control values before the row can be shared
by scan, Intel and AT&T output. Masked, EVEX.b and memory inputs do not
use these plain register rows.
Successful plans return only the compact ID and length; they do not construct
operands or text. Installed scan adapters retain precedence, and every miss
returns to the existing extension and generated decoders. Non-EVEX and
non-64-bit inputs bypass the new plan helper. DIET, reduced, custom-runtime,
kernel and other host builds retain their original scan entry.

The same opcode index also tags ordinary packed EVEX moves and full-tuple
broadcasts. Their canonical ID depends on the mandatory prefix, W and vector
length. Reserved vvvv/V' fields, masking and broadcast/rounding modifiers keep
their existing validation. A 32-entry ModR/M table supplies ordinary register
and memory extents; only mod=0 with SIB needs the SIB base to distinguish a
disp32 address. The complete instruction must fit before its ID and length
are returned. Address, register and operand details still use the full reader.

The scan helper and plans occupy their own code and read-only sections.
`suite/synctools/x86_vector_output.cpp --evex-scan` emits
`X86GenEvexScan.inc` from the same canonical probes as the full vector output
rows. Rebuild this generator against the current Capstone library after
changing those forms, and regenerate both the default output and the scan
projection. Transfer probes cover load/store direction, extension registers,
ModR/M and SIB values and displacement extents before admitting an ID. The
generator rejects opcode-index collisions and IDs outside the compact
representation.

The six-architecture Linux x86-64 static Release build with Clang 18 and
GNU ld uses the existing EVEX scan records before constructing an `MCInst`
when the input starts with a complete AMD64 EVEX header in maps 1–3 and
the source-owned extension table leaves the opcode to the generated
decoder. The record validates the prefix and ModR/M and uses the SIB base
when it affects the displacement length. A hit returns the public ID and
instruction length in a single integer. If the lookup misses after checking
the map and opcode, the iterator enters the canonical scan decoder directly.
The early lookup covers both register and memory forms also recognized by
the later scan helpers. Encodings that may belong to an extension,
short input, and other prefix forms keep the ordinary extension order.
The standalone archive uses its weak empty reader and the generic scan path.

In that mixed build, the canonical decoder initializes the header directly
for an unprefixed 64-bit EVEX instruction that passes its existing
normalization check. It reuses the generated opcode lookup, operand reader,
and legality checks. Encodings that need prefix normalization keep the
existing path.

The register projection is generated by
`suite/synctools/x86_operand_specializations.py` from the verified EVEX
register rows. Build `suite/synctools/x86_vector_output.cpp` against the current
full Capstone library and run it with `--public-evex-memory` to regenerate
`X86GenPublicEvexMemory.inc`. The memory generator validates the public ID
and the consumed length across addressing forms before emitting each row.

The same six-architecture static Release configuration projects the public
ID and length for PE32 VEX and legacy SSE records that reach the scan
fallback. The single-instruction and batched scanners share the bounded
ModR/M, SIB, VEX2 and legacy 0F plan readers in `X86PackedScanPlan.h`.
The VEX3 0F38 and 0F3A rows come from the 32-bit opcode tables. A W-set
VEX3 row is admitted only when both W lookups produce the same plan.
Source-owned extensions and ambiguous LDS/LES encodings retain the normal
decoder. Instructions requesting text or detail use the existing path.

When text and details are disabled in the mixed static x86-64 build,
the AArch64 decoder classifies common little-endian immediate instructions
without building operands. Compare-and-branch and test-and-branch share
one opcode table indexed by register width and branch kind. B.cond uses
the same public ID mapping as the full decoder; BC.cond keeps its feature
check in the full decoder. Text and detail requests, big-endian mode in
this build and the remaining forms use the ordinary AArch64 decoder.

AArch64 maps the public instruction ID before inspecting the implicit
register and group lists. If all three lists are empty, there is nothing
to append. Otherwise the normal append operations preserve existing entries.
AArch64 and x86 register queries copy the active implicit prefixes before
appending explicit operands. The unused tails of the output arrays are
not part of either copy.

The mixed static Linux x86-64 build uses the generated PowerPC
primary-opcode mask to send ordinary instructions directly to the
32-bit decoder table. Prefix instructions and majors used by QPX, SPE or
paired singles keep the existing feature and table checks.

PowerPC maps the public ID before doing any work specific to detail
records. Empty implicit lists need no appends. The same mapping row
supplies the instruction format and branch form; branch predicates and
CR0 updates also require the live detail option. In the mixed static
build described above, fresh detail records copy short implicit
register and group lists from the decoded instruction's mapping row.
Long lists or lists with existing entries use the common append helpers.
Group order, branch predicates and condition-register updates follow the
same mapping. For register and immediate operands, the generated access
is final when there are no operand ties. With ties, both ends still use
the shared access adjustment.

The single-record x86 scan fallback in this configuration reuses the
batch reader's generated F2/F3 mandatory-prefix plans for AMD64.
A compact projection yields the public ID and consumed length after at
most one REX prefix. Table misses and incomplete encodings use the
existing decoder. The new reader and its plans follow the established
readers in the late executable segment. The PE32 fallback section keeps
the original alignment of the RISC-V scan that follows it.

The mixed static Linux x86-64 Release build uses the same generated
implicit detail records in 16-, 32- and 64-bit x86 modes. One word
contains the public instruction ID, short implicit register lists and
groups. The generator derives the rows from the full instruction
mapping. The canonical mapper handles longer lists and instructions
whose details depend on the mode or operands.

In the mixed static Linux x86-64 Release build, exact `CS_MODE_16` uses
a separate public iterator. Text-off scans without detail use the public ID
and fixed extent projected by `x86_operand_specializations.py`, plus the
ModR/M address tail. A segment prefix on MOV (88-8B) does not change
that extent. Absolute MOV offsets (A0-A3) take the address width
independently of the operand width. Both printers use the matching
88-8B MOV record for operand order, size and access. An absolute offset
has no ModR/M byte and stays unsigned in detail, unlike a displacement.
Intel and AT&T share address and immediate readers, but use separate
operand order, mnemonic and access records. The generator checks the
ModR/M and immediate offsets before sharing records across operand-size
overrides. The reader writes the actual offsets from the prefix and
opcode lengths. The linker places the scanner and its lookup tables
before the printers so that changing a writer cannot separate the
scanner from its tables.
INC, DEC, PUSH and POP share one row per opcode group,
dialect and width. The low opcode bits supply the register for both the
operand spelling and the detail record.
Far pointers keep selector and offset order distinct from the two encoded
fields. MOVS uses generated memory and implicit-register records. The
unary F6/F7 forms take one operand; only the TEST form has an immediate.
Regenerate these with `x86_simple_output.cpp --legacy16` against a full
x86 build with AT&T support. A custom mnemonic keeps generation on the
ordinary decoder. Unrecognized encodings, unsupported options and text-off
requests with live detail stay on the ordinary path.

Two constant tables map each x86 opcode to its public instruction and mapping
row, and to the registers that its assembly names in either syntax. They are
generated from the mapping by `suite/synctools/x86_insn_lookup.c`; opening a
handle only refers to them.

The Intel printer in the mixed static Linux x86-64 build uses the
register table to recognize opcodes without embedded
register operands. The table also marks the two-register forms, so
the printer still emits their operands in order. An out-of-range opcode
uses the ordinary lookup.

The mixed static Intel printer reuses the generated register-pair rows
for AMD64 byte immediates and accumulator ALU and TEST immediates.
REX selects the byte register bank, but REX.B never extends AL or EAX.
Sign-extended REX.W accumulator immediates stay on the ordinary path.
The immediate writers follow the packed scan sections in the linker
script so changes to those writers do not move the scan tables.

The PE32 Intel miss table also selects the scalar writer for MOV byte
immediates, accumulator TEST and unprefixed A0 through A3. These last
four encodings have no ModR/M byte. The address starts at byte one,
and both displacement fields contain the unsigned 32-bit offset, even
when bit 31 is set. ModR/M-based addresses retain their original signed
displacements.

On the mixed Linux x86-64 static Release path, the Intel PE32 reader
uses the existing 0F map for unprefixed packed floating-point operations
and SHUFPS. The vector entry tests 66 0F first, then routes the remaining
unprefixed plans except 0F 1F to the existing i386 writer. That writer
still checks the ModR/M byte, addressing and any immediate. NOP and
ordinary 66-prefixed register pairs keep their shared writer.

In PE32, unprefixed 0F 12 and 0F 16 share a row pair per opcode.
The ModR/M byte selects MOVHLPS or MOVLHPS for a register source and
MOVLPS or MOVHPS for a memory source. The generator fills only the
unprefixed register slots; the 66-prefixed loads still require memory.

The mixed AMD64 Intel writer shares VSIB address decoding between EVEX
gathers and scatters. The data vector is a read/write destination on
gather and a source on scatter. Only gather requires a distinct index
register. Both update the writemask. No-base addressing, incomplete
displacements and unsupported options use the ordinary decoder. Compile
the two operand orders separately and place the scatter writer after
the shared readers, so it does not change their layout.

On mixed static AMD64 builds, the AT&T iterator handles unmasked
VEX and EVEX register shifts with an immediate (map 0F, 71–73) on the
vector miss path. ModR/M.reg selects the operation and the inverted
vvvv field names the destination. The Intel and AT&T writers select
the same generated group and width rows. The mixed build shares those
immutable tables through hidden aliases in the Intel writers; the scan
tables remain local. AT&T emits the immediate,
source and destination in that order and uses the corresponding operand
access fields. Filter the opcode before entering the writer. Register
permutes and shifts share the bounded byte formatter with the Intel
writer, without changing the general immediate path.
Memory, masks, reserved forms and truncated encodings
continue through the ordinary decoder. The AMD64 writer has a separate
ELF section from the PE32 scalar shifts. Regenerate the tables with
the default output and the `--evex-shifts` option of
`suite/synctools/x86_vector_output.cpp`.

For a single REX prefix followed by a register PUSH or POP, the AMD64
AT&T miss reader reuses the unprefixed row. The B bit extends the opcode
register. The reader keeps the full REX byte and the row's implicit
stack accesses. Prefix chains and memory operands use the ordinary path.

The mixed static PE32 AT&T formatter uses the generated legacy
SIMD writer for the low-word shuffle. It admits the instruction on the
scalar formatter's miss edge and keeps the following executable sections
at their existing addresses. Other encodings use the original fallback.

On x86-64 the PE32 AT&T writer masks a 16-byte mnemonic load.
The mixed GNU link places its sliding mask after the fixed-size VEX
and immediate tables, instead of appending NOPs to the writer.
The ordinary and indexed readers keep their existing admission rules.

The PE32 AT&T SIMD reader uses the same 32-bit plan for register
and memory output. It holds the mnemonic pool descriptor, public ID,
group and access flags, and the significant operand-order bits. Only
the three-operand order uses the middle VEX register. The generator
rejects other orders and permissions. The canonical address plans and
the full-decoder check remain independent of this projection.

The pure PE32 scan also tries the same generated VEX3 records at feature
selection for bare C4 instructions. The record must certify the complete
length and the public ID, and source-owned opcode families still reach
their original decoders. The earlier entry has its own ELF section after
the existing decoders and tables.

Regenerate `X86GenVexPublicPlans32.inc` with
`suite/synctools/x86_operand_specializations.py` after changing the canonical
operand tables. Its records and the PE32 reader have their own code and
read-only sections so the shared iterator and the other backends retain their
established addresses in the GNU ld build.

In full userspace Clang builds, the standard 64-bit Intel output path also
admits unmasked EVEX.W1 packed load/store forms with 66/F3 prefixes and
ordinary base or RIP-relative addresses. The existing output eligibility
checks preserve custom callbacks, syntax and option behavior. Reserved
fields, vector lengths and complete displacement extents are checked before
writing text or details. A disp8 uses the full vector tuple; disp32 stays
unscaled. Indexed and absolute SIB forms retain the general reader.

The existing memory branch calls a separate dispatcher, which tries the
canonical broadcast reader before the packed-move writer. Its private
broadcast entry reuses the caller's six-byte extent check. Both writers
retain their encoding checks. Other compilers keep the original static
broadcast reader. The separate writer and its records use dedicated ELF
sections; the vector-register formatter remains shared with the established
vector writer. `suite/synctools/x86_vector_output.cpp --evex-memory` derives
`X86GenEvexMemoryOutput.inc` and checks the complete operand record against
the canonical decoder. Regenerate this projection alongside the default
vector rows and `--evex-scan` after changing those instruction forms.

Legacy RAO-INT (`0F 38 FC` with its operation-selecting mandatory prefix) and
VEX CMPccXADD use the source-owned atomic handler in `X86Mapping.c`. They
reuse the existing atomic mapping and printers while retaining their own
raw prefix, opcode, REX and displacement metadata. RAO supports 16/32/64-bit
code modes; VEX CMPccXADD requires 64-bit mode. The memory reader owns SIB,
address-size overrides and 16-bit addressing. The handler rejects LOCK,
register-only operands, conflicting mandatory prefixes and reserved VEX
fields before returning a decoded instruction.

The full x86 decoder recognizes the 128- and 256-bit VEX forms of
VPMADD52LUQ and VPMADD52HUQ (AVX-IFMA). The memory forms have their own internal opcodes and use
the ordinary signed VEX disp8. Their printer and operand access records
match the existing unmasked operations. EVEX retains tuple-scaled disp8.

The prefix reader shares the selector's byte classification. A first ordinary
opcode, optionally after one REX in 64-bit mode, skips the legacy prefix loop;
vector escapes reuse the existing payload parser. Other prefix sequences keep
the full ordering and conflict checks. The reader reports when it has consumed
no legacy prefix and at most one REX. This path supplies the known absent size
overrides to the shared size policy and enters the existing legacy opcode
reader directly. ID selection and prefix validation keep their existing rules.
Both paths retain checked reads and full instruction-state initialization.

The x86 operand reader and translator specialize common scalar and vector
operand sets from the full and reduced `X86GenDisassemblerTables*.inc`
descriptors. Run `python3 suite/synctools/x86_operand_specializations.py` whenever
those descriptors, opcode tables or `X86Lookup16*.inc` change; `--check` verifies
`X86GenOperandRead.inc`, `X86GenOperandTranslate.inc`, `X86GenOperandScan.inc`,
`X86GenLegacyTerminal.inc` and `X86GenVexScan.inc` without writing, and runs in the
unit suite when Python is available.

The reader selects up to two scalar or four vector operands after ignoring
duplicates. It calls the same register, memory, immediate, VVVV, writemask and
VSIB helpers as the generic loop. Reserved VVVV checks, register restrictions
and compressed displacement scaling remain active. Translation selects up to
three scalar or five vector operands, resolving duplicates in original order,
including forward references. Scaled R/M and VSIB encodings share translation
sequences after the reader has applied their addressing rules. Register-encoded
immediates, opcode-changing comparison predicates and other operand shapes
retain their generic paths. UD1 and the explicit Intel UD0 form select the
generated r32/rm32 descriptor once after prefix validation. The operand reader,
scanner and translator then use their ordinary descriptor dispatch. Default
and AMD UD0 keep the original empty descriptor and require no ModR/M.

With text and detail disabled, selected scalar and three-operand VEX shapes
combine operand reading and translation validation in one generated dispatch.
The latter have one REG, one VVVV and one RM or VSIB operand, with scalar,
XMM/YMM or matching memory types. This bounds generated code while covering
arithmetic and gather families. Cases derive from the intersection of reader
and translator descriptors, keyed by both sequences so duplicate translation
order is preserved. Operand setup runs only after a case matches. All reads
finish before the shared final decode checks, size assignment, opcode
initialization and operand validation. The shared private
`X86DisassemblerTranslator.h` owns the translation implementations for both
paths.

One shared parser reads prefixes and opcodes before selecting a terminal or
generic ID lookup. Ordinary legacy instructions with no prefix or one REX use
generated terminal plans for selected scalar operand shapes in the one-byte
and two-byte maps. Each terminal packs the instruction ID, operand-set index
and operand-handler index, avoiding ID-to-descriptor-to-shape lookups at runtime.
The plans derive from the same full/reduced opcode tables and operand helpers;
they do not define another instruction set. Direct decisions embed terminals;
indexed decisions retain their ModR/M read and branch selection, including
invalid IDs. Generation checks every selected ModR/M value and packed result.
For compact scan results, the same plans have a public-ID projection derived
from `X86MappingInsn*.inc` and `x86.h`. It uses the same operand readers and
decision kinds, while avoiding a subsequent UID-to-public-ID lookup. Raw and
operand-producing decoding retain internal IDs and their original state writes.

Full decoding uses the same terminal groups to read, validate and construct
MCInst operands in one handler, removing a second operand-shape dispatch.
Generated handlers reuse the owning translation helpers and preserve duplicate
operand order. Size is assigned after final read validation and before
translation, including translation failure. The completed raw state still feeds
prefix and public-detail metadata. Nonterminal instructions retain generic
translation; EVEX keeps raw decoding so normalization, displacement repair and
prefix restoration retain their order. Raw and scan entry contracts are unchanged.

Public scans additionally admit three-operand scalar and ordinary XMM/MMX
descriptors when their exact ordered reads already occur in the compact scan
dispatch. Generation proves every descriptor's register/memory requirements
before merging handlers with identical reader calls. New reader sequences stay
generic, keeping the common iterator's dispatch bounded. Raw tables and handler
numbering remain unchanged: the raw entry can inherit size flags from its
caller, including on truncated input, while public scan state starts fresh.

The public iterator also uses the projection's unused operand-set bits to
separate the ModR/M requirement from the optional immediate-read sequence.
Generation reconstructs and checks the original ordered reader calls. The
handler index remains available to native batches and other scan callers,
which retain their existing dispatch. Both choices use the same readers,
legality decisions and finalization.

The 16-bit rows compose the existing primary and operand-size lookups only when
their decision kinds match. Both then require the same read, and the second
lookup either reads nothing or reuses an already successful ModR/M read.
Equivalence comes from the existing lookup ranges. Rows for operand/address-size
prefix combinations keep the primary ID with an operand-size override and use
the equivalent secondary ID without one; both still preserve the secondary
lookup's read requirement. Different read requirements,
address-size repairs and UD0/UD1 runtime operand overrides retain generic
selection. No failed secondary read or cursor update is removed from that path.

The terminal admission rule excludes LOCK, REX2 and vector prefixes. Generation
also checks every selected ModR/M against both operand sequences: REG operands
must be admitted GPR, XMM or MMX classes; opcode-register operands must be GPRs.
An RM operand must match its register or
memory form, and immediates must neither encode registers nor change the opcode.
Any incompatible descriptor keeps the generic path. Under this admission rule,
REX produces only valid GPR/XMM indices, MMX indices are masked to three bits,
and a successful legacy address read
produces valid base/index registers. These facts discharge the operand fixup
and translation checks for scan terminals before code generation. Segment,
control and debug registers are excluded, so these compact readers also omit
the MOV-to-CS rejection and MOV-control/debug ModR/M repair. Generic and raw
decoding retain those checks. Opcode 90 with REX.B keeps the XCHG repair path;
F3/PAUSE is outside the prefix admission.

The compact scan result also admits unprefixed 64-bit C4/C5 instructions with
ordinary GPR, XMM/YMM, memory and plain immediate operands. Generated UID flags
derive register/memory legality, VVVV use and immediate-read patterns from both
operand sequences. Prefix parsing, attribute selection and opcode decisions
reuse the generic decoder's policy; checked address and immediate readers
consume the same bytes. An unused VVVV field must still be zero after inversion.
Within these admitted forms, the VEX register indices and ordinary addresses
already satisfy the operand fixup and translation checks.
The VEX metadata word combines these flags with the public ID from the same
mapping source. Unmapped UIDs retain their existing mapping behavior. Neither
projection changes opcode admission, prefix checks or operand-read ordering.

For these C4/C5 forms, W/L/pp select generated pointers to the existing packed
opcode rows. The generator verifies those row numbers against the owning
packed-table generator before emitting them. Prefix parsing and map validation
still precede this lookup, and the same metadata and operand checks follow it.

Source-owned extensions retain precedence. The extension dispatcher and compact
C4 fallback share a map/opcode family classifier. An ordinary unprefixed C4
instruction bypasses the source handler in the outlined fallback, without
adding opcode-family tests to the ordinary scalar entry. Legacy prefixes, other bitness,
VSIB, masks, register-encoded immediates, opcode-changing predicates and special
size repairs keep generic decoding. An admission miss restarts that path from
the original bytes. The raw and operand-producing interfaces retain their
existing state and failure contracts. VEX admission runs after successful
legacy terminals, without retaining prefix-loop state across those readers.

The same ModR/M, SIB, displacement and immediate readers serve both outputs,
with a constant materialization policy. Raw decoding retains all fields and
failed-read state. Scan terminals consume and bounds-check the same bytes but
retain only control state before the shared final checks and opcode setup;
they do not build register/address values merely to discard them. Identical
scan read sequences share a generated switch case and one finalization. The
MOFFS absolute addresses use the same address-size read and retain displacement
and immediate metadata in raw output. Incoming raw size flags still use generic
MOFFS ID selection, including truncated reads. The completed scan result does
not expose a raw instruction. Its null-`MCInst` entry still returns the same raw state as
the generic reader. VVVV and EVEX/VSIB checks remain on the paths that need them.
Other encodings retain generic ID selection, prefix validation and final checks.
Unselected shapes use the original reader. After reading and final
checks succeed, the private
`X86_SCAN_RAW_READY` result returns them to the backend's size assignment,
displacement correction and translation. It does not mean translation has
succeeded. Selected cases complete translation before returning
`X86_SCAN_COMPLETE`; the raw entry with a null `MCInst` retains its existing
zero-on-success/nonzero-on-error contract.

Source-owned extension dispatch still precedes the generated parser. EVEX keeps
its raw path and existing normalization and restoration order: APX prefix bits
are restored after raw decoding and before backend translation, while
scalar-compare P2 restoration stays in the successful public-output path. The
GFNI displacement correction remains before backend translation. Public output
modes and instruction state remain caller-local.

The dedicated scan entries share the parser with raw decoding. Their scalar
terminals return only the validated ID and length before constructing
the requested compact or `MCInst` result. They need no intermediate opcode
translation because terminal admission excludes acquire/release prefixes and
opcode-changing operands. Prefix, opcode, ID selection, prefix validation,
terminal, checked scalar reads and compact ModR/M helpers stay inline so the
compiler can remove unused local state.

Compact results first try unprefixed and single-REX legacy headers, plus
16-bit size-prefix headers, in the shared readers. These common instructions
finish without a separate extension-prefix walk. The existing feature-byte
flags and 0F refinement predicate defer possible source-owned extensions before
a generated invalid terminal can reject them. Mixed mode flags retain the
original extension-selector ordering because its CS_MODE_64 test differs from
the raw decoder's 16/32-bit priority.

The shared byte classifier includes the C5 and 8F headers in compact legacy
exclusions, so admission uses one mask. Their existing prefix and extension
routes retain the same precedence.

The public iterator selects a terminal from a bounded ModR/M peek before the
shared reader consumes SIB and displacement bytes. The complete reader still
runs before invalid-ID rejection. Native batches retain their original read
order, and both interfaces share the same generated decisions and operands.

The public iterator completes an admitted terminal through the shared output
helper before joining fallback result handling. This keeps its public ID,
length and zero alias adjustment separate from the result object passed by
address to cold decoders. Initial admission and fallback routing remain shared
with native batches; the fallback selector stays inline and does not repeat
initial parsing. Byte copying, detail-pointer lifetime, callbacks and cursor
updates retain their common core policy.

On an admission miss, the extension selector supplies the bounded first
non-prefix offset. Ordinary terminal admission and the outlined compact reader
retain operand/address-size prefixes, segment prefixes and ordered REX prefixes
in 32/64-bit mode, including repeats. The 16-bit reader retains its
size-prefix-only loop. Prefix field updates and size calculation use the full
parser's helpers, including clearing REX when a legacy prefix follows it.
Generated size-prefix rows select ordinary scalar instructions and multi-byte
NOPs. REX.B opcode 90, relative-size repairs, 64-bit prefixed MOFFS and other
unproven shapes restart generic decoding from the original bytes. These rows
apply only to fresh compact state; raw decoding retains its original selection
when incoming state already contains size flags. Each bitness enters the shared
reader with a constant mode so unused size and prefix branches can fold away.

Compact terminal state stays local to its shared readers. The opcode reader
returns to generic decoding before three-byte maps and operand-bearing 3DNow
headers, which are outside the terminal tables. The outlined generic fallback
owns a separate state. No terminal copies register/address values merely to
discard them; byte consumption, bounds and legality still come from the shared
readers.

After the initial admission miss, the scan entry runs the existing extension
selector once. Source-owned
extensions keep their handlers and precedence; EVEX enters the same backend
after extension dispatch, retaining normalization and restoration. Generic raw
results share backend size assignment, displacement correction and scan
translation. The normal backend inlines the same post-extension implementation
with its original option checks; the scan-only entry uses a constant policy so
it does not carry full-output construction. Public ID mapping, aliases, byte
copying and cursor advancement
remain in the common core for both decoding APIs.

Instruction ID selection specializes the existing rules for each bitness. In
32- and 64-bit legacy encodings without operand/address-size or repeat prefixes,
ordinary opcodes take the direct attribute lookup. Opcode 90 and other prefix
combinations retain the size, mandatory-prefix and XCHG repair rules.
For Group 8 and register BTC, F2/F3 do not replace the operand-size override.
The handwritten mandatory-prefix resolver retains 66 while the prefix reader
retains the HLE hint; adjacent POPCNT/TZCNT/LZCNT keep their opcode-selecting F3.
The tentative 16-bit opcode lookup uses that same resolver, so ignored REP or
HLE prefixes cannot select a 32-bit memory operand beside a 16-bit register.

The decoder's packed decision tables derive from the original full/reduced
`X86GenDisassemblerTables*.inc` inputs. Direct decisions embed one or two
instruction IDs in the existing four-byte entry; other decisions retain their
ModR/M-table offsets. The read-required flag is independent of those IDs, so
invalid split entries still consume ModR/M. The trailing 3DNow opcode keeps its
explicit ModR/M requirement. Identical complete opcode rows share storage.
Run `python3 suite/synctools/x86_disassembler_tables.py` after changing the
inputs or decoder context definitions. Its `--check` mode verifies generated
output and every context/opcode/ModR/M result against the original tables,
including read requirements, and rejects values outside the packed format.
This check runs in the unit suite when Python is available. Edit the original
tables, then regenerate; the packed tables are not a separate instruction
definition.

Implicit register and group counts are projected from `X86MappingInsn*.inc`
by `suite/synctools/x86_mapping_counts.py`. Counts stop at the same first zero as
the runtime helpers and use each array's declared capacity. Bit 14 of the same
record marks internal opcodes handled by the implicit-register repair switches in
`X86_get_insn_id`. The generator derives candidate public IDs from those switches
and requires their defaults to do no work. It distinguishes the `MOVSL` and
`CMPSL` string opcodes from SSE forms sharing their public IDs; those SSE forms
have no implicit string registers and skip the repair block. Other public IDs
also skip the block.
Full-array copies, correction order and branch-group insertion remain unchanged.
Run the generator after changing either mapping table or the repair switches.
Its `--check` mode and unit checks validate the full/reduced projection and reject
statements that cannot be skipped under this guard.

The legacy x86 full Intel and AT&T printer tables store mnemonic lengths in
unused high bits of their existing opcode records. The string bytes and operand
fragment masks remain authoritative. After updating `X86GenAsmWriter*.inc`, run
`python3 suite/synctools/x86_mnemonic_sizes.py`; `--check` verifies every string
length, offset and operand fragment, and rejects layouts without enough spare
bits. Reduced writers retain their original append path. The known-length
`SStream_concat0_n` helper copies exactly the supplied string bytes, with bounded
fixed-size copies for short names; truncation, markup and index repair retain the
general writer. It requires a NUL-terminated source whose bytes do not overlap
the append range.

The full Intel printer projects short, shared operand paths into
`X86GenPrinterQuick.inc`. It selects a complete path once when that path has at
most five helper calls and appears in at least sixteen opcode rows; other paths
use the original fragment chain. Every helper, argument, literal and call order
comes from the existing generated writer. The projection does not merge stream
calls or move detail writes. DIET uses the same dispatch with its existing
helpers; AT&T and reduced writers retain their original dispatch.

Run `python3 suite/synctools/x86_printer_dispatch.py` after mnemonic-length
generation. It inserts the table and dispatch includes and validates opcode
alignment, terminal paths and supported fragment syntax. Its `--check` mode
rejects stale output, and parser tests reject conditional or unowned work.

The full Intel printer can preflight its generated body once, after lock/rep
prefixes have been emitted. With the standard formatter, an open plain stream
and sufficient remaining capacity, it uses a separate instantiation of the short
paths and the same stream copy bodies without per-token state/capacity checks.
A generated 32-bit opcode record combines the mnemonic offset, length and path
selector. The entry appends the mnemonic before transferring to the selected
path, so that path does not carry the prefix state through its helper calls.
This instantiation also includes short `printanymem` paths: LEA and BND use only
a few opcode rows but should not require the general fragment chain. Other
paths transfer to the original general printer before appending the mnemonic;
the private instantiation does not duplicate the general operand-fragment chain
or its two packed opcode tables.

Custom formatters, markup, closed/full streams, DIET and reduced builds retain
the original path. The decode, operand/detail writes and public interfaces are
unchanged. This instantiation is confined to GCC-compatible user-space builds.

The projection also generates the maximum body extent from every original
opcode path, including dynamic mnemonic suffixes and literals. Scalar helpers
are bounded by 32 bytes: signed 64-bit decimal needs at most 21, and register,
hexadecimal and predicate tokens are shorter. A memory helper is bounded by
192: four scalar components, scale, brackets and separators need at most 159,
plus at most 12 qualifier bytes. The current longest generated path is 392
bytes, including two memory operands. A compile-time check ensures it fits the
stream; the entry reserves its terminator too. New helpers require a bound in
`path_extent`; changes to existing helpers must preserve or revise that bound.
The prechecked append bodies assert their contracts in debug builds. Direct
printer tests compare complete streams and instruction/detail state with the
generic path at every stream index, including capacity and markup boundaries.

In the mixed Linux x86-64 Release build, short prechecked Intel mnemonic
copies include the source terminator. Two fixed-size copies cover the exact
extent and preserve the following stream bytes. The printer generator verifies
the minimum length and terminator of each admitted row. Other token lengths
use the ordinary bounded append.

The prechecked Intel address printer initializes each memory operand through
one detail slot. The built-in formatter cannot inspect the intermediate
state. The general printer retains its ordered writes for custom formatters.

Within this prechecked instantiation, hexadecimal magnitudes are written
directly into the final stream. The existing extent covers the optional minus,
`0x` prefix and at most sixteen digits. The helper preserves the terminator,
stream flags and untouched tail bytes. It lives in a separate translation unit,
appended after the existing CMake/Make objects, to keep it out of the large
printer body and preserve that body's layout. Generic formatting and callbacks
continue to use the shared stream implementation.

The Intel register-name offsets also carry three length bits in their existing
16-bit records. `suite/synctools/x86_register_name_sizes.py` derives them from
`X86GenRegisterName1.inc`, preserving string bytes, suffix sharing and offsets;
run it after regenerating that include. Its `--check` mode verifies freshness
and register-enum cardinality, and rejects offsets or names outside the packed
format. AT&T's register table and the public name API are unchanged. The Intel
printer uses `SStream_concat0_small` for these names of at most seven bytes. This
stream-owned helper copies the terminator with bounded scalar loads/stores,
retains closed/markup/truncation behavior, and is a no-op in DIET. Other stream
consumers retain their existing append implementation.

The Intel and AT&T printers skip the extension-name query for MC register
numbers below the source-owned extension bank. Numbers at or above its base
still use the existing mapping and name query, which owns full bank validation.

With the default userspace formatter, the Intel/MASM printer fills operand
access and flags once, after explicit and implicit operands are complete. A
custom formatter can observe partial detail or change options, so it retains
the earlier assignments as well; kernel and custom-runtime builds retain that
path too. AT&T keeps its separate ordering and mask handling.

The six-backend Linux x86-64 static Release build with Clang 18 and GNU ld
uses preordered AT&T operand access rows. The generator reverses the
canonical sequence up to its terminator and translates `CS_AC_IGNORE` to
zero. The final byte of the six-byte row stores the index into the shared
EFLAGS table. The resolver restores the zero terminator when copying the
access values and preserves EFLAGS for a missing row. The printer writes
flags and operand access at the usual points, which preserves the detail
visible to custom formatters.
The packed Intel resolver tests for a missing opcode before lookup, so
its table contains only mapped rows. AT&T retains the empty row for
branch-free operand access copying. The generator checks the register and
ALU plans that use mapped rows directly.
Raw archive users and opcode IDs outside the generated table use the canonical
access resolver. The EVEX mask fixup still reads the original Intel-order row.
In this build the canonical AT&T printer maps a register operand once and
uses that public ID for both the operand record and the size table. The
memory-register path and the access/EFLAGS assignments are unchanged.
The printer retains its previous text section size to keep the following
decoders aligned. Run `python3 suite/synctools/x86_att_register_forms.py --check`
after access-table changes to verify the generated ordering.

When built without cstool and cstest, this mixed target selects a public
iterator at open and refreshes the selection on changes to mode, syntax,
text, detail or skip-data. Only the function is cached. Each call still uses
the current instruction, detail storage and formatting hooks. Exact 32-bit
and 64-bit x86 readers share the existing scan plans or text writers.
Unrecognized scan plans fall back before consuming any input. Builds with a
scan adapter keep the adapter path. The prepared 32-bit reader can call the
optional AT&T record writer, so GNU section GC retains that writer when the
printer archive supplies it. The installed archive need not supply it.

The mixed Linux x86-64 static Release scan iterator queries the validated PE32
SSE rows after the existing instruction and feature checks have routed an
encoding to the legacy prefix fallback. The fast path accepts exact 32-bit mode
and one mandatory prefix followed by the `0F` map. An unrecognized row,
truncated encoding, or other mode tail-calls the original prefix decoder.
The iterator still owns cursor updates and skip-data. Native bulk and raw
instruction decoding retain their original entry, and ATT/Intel text and
detail do not use this shortcut. The ELF alias holds the canonical prefix
decoder in its existing local emission order; using a C alias hoists it and
moves the surrounding scan functions under Clang 18.

The x86 postprinter finds the first memory operand and presence of mask
registers in one pass. Broadcast and mask-only repairs reuse these facts, while
narrowing, x87 and RCL repairs retain their original order and conditions.
Broadcast decorators still come from the formatted text, including custom
formatter output; eligibility does not assume an encoding or instruction class.

The private x86 output stream initializes its empty string and scalar state
without clearing the unused character tail when the active userspace formatter
is the system `vsnprintf`. Its readers consume only the terminated text prefix.
Custom formatters retain the complete clear because they can inspect the whole
destination capacity.

In the six-backend iterator build above, a non-x86 printer can also start
with an empty string instead of a cleared buffer when no postprinter is
installed and all memory and formatting hooks are the system defaults.
An allocation hook could change the formatter during printing. In that case
the full buffer must already be clear. Splitting a finished string without
a postprinter skips leading spaces and tabs in place and reads through the
first NUL, since alias rewrites can leave the cursor past the visible text.
In the eight-backend reader, a four-byte instruction needs only a single
copy before a postprinter can inspect the public bytes. Other lengths
retain the bounded head and tail copies. The shared stream API and
public output-array clearing are unchanged.

### x86 iterator templates

The optional `CAPSTONE_X86_WORD_TEMPLATES` reader serves `cs_disasm_iter`
and the private static text iterator. It does not change bulk disassembly,
the batch scanner, or the semantics of `CS_OPT_TEXT`: turning text off does
not request decoded operands. A handle reselects its reader after option
changes. The 32/64-bit tables require Intel syntax and the default ABI and
detail options. In the eight-backend static build with both options, Clang
15+ and AT&T enabled, exact 16-bit mode reuses the existing packed reader
for Intel and AT&T. Check it with `x86_verify 16 --seed=12719`. Its misses
must call the ordinary iterator, not the word selector. Other configurations
keep their ordinary 16-bit dispatch. The reader also checks live callbacks and
mnemonic overrides before entering a template. The scanner is instantiated
once for ordinary x86 handles and template misses. Other architectures
enter the shared iterator with scanning disabled, without allocating the
scanner's frame or probing a template.

`X86WordFields.h` separates the length calculation from output selection.
For the common case the next cursor depends on the opcode, ModR/M and SIB,
not on the selected output row. Bare VEX and longer prefixes have their own
parsers. A short buffer is copied into a zero-filled scratch window; the
reported length still has to fit the original input. A missing row or a
failed guard leaves the cursor and record untouched for the original reader.
The fallback must not reenter the template dispatcher.
For a common text or detail hit, row validation is the last fallible
step. The iterator can then advance the cursor before writing operands,
using the saved input start and address for displacements and targets.
For one-byte and 0F opcodes, `x86_word_scan` separately projects the
**output** trees and leaf guards for each REX and ModR/M byte. The plan
contains the immediate size and a mask selecting only ModR/M bits that
can change the checked row. A zero choice is a miss; a text-only choice
must take the full parser for detail. Never infer output validity from
a scan ID. The generator checks every mask against all 256 choices and
rejects trees or guards that depend on SIB-varying bits or the deferred
immediate. The 0F C2 predicate and group 3 still use the full parser.
The direct 64-bit output path selects the C4 or C5 prefix length before
reading the opcode and ModR/M. Both use the same VEX parser and guards;
C5 implies the 0F map. A separate VEX **output** projection covers map, opcode,
W, L, pp and memory/register form. Only choices that select the same
checked, fixed-size row for every vvvv, or that accept only encoded
vvvv=1111 for direct output, may bypass the tree. Dynamic register and
immediate guards still take the full reader. For two registers followed
by memory, the generator can prove a fixed six-piece text sequence, three
ordinary value slots and an index/scale plus displacement patch. Only
a non-short VEX choice uses the no-slots bit for this shape. All other
extra detail patches and special text take the full reader. The extension bits come from the REX table without its two
presence bits. Never treat a VEX prefix as an actual REX prefix.
The writer uses the actual SIB and immediate to fill output fields.
Without a SIB, clear the whole SIB record including padding.
A direct non-memory detail row whose final two slots are empty needs
only its first two fragments, their patches and the optional number.
Both the primary and VEX projections encode this property and the
all-four-slots-empty case in the selected 16-bit entry. The low 13 bits
are the row index. The generator checks that every omitted patch targets
the spare operand, that both text tables start with an empty entry and
that register forms have no address fields to emit. It also proves that
these short rows never index a slot with the low immediate byte. They
read any number from the original input without first adding that byte
to the word used for register selection. No slots does not
mean no operands: copy the operand image, write the number and format it
as usual. No patch may leave a nonzero spare operand.
In 64-bit mode, text output can reuse the short writer for these same
checked rows. Text-only projections and rows requiring additional
operands still use the full writer.

On little-endian AArch64 with NEON and the standard detail layout, pack
the common register and group fields and their surrounding clear bytes
into ten complete vectors. The two eight-byte runs beginning at the
read and write counts come from independent in-record vector loads;
the upper halves are discarded, even for the last generated record.
Other layouts retain the portable stores.
Only the low two halfwords of a pair are widened into the output.
For projected detail rows, clear the unused lanes early except for the
first eight bytes of the spare. Clear those after the last patch.
The text tail clear uses the start of the tail as its store base.

In Linux x86-64 userspace builds with Clang 15+, select a copy of the
same detail reader compiled for AVX2 and BMI2 only when both are
available on the host. In this build the x86 detail writers clear the
common header as one block, copy its register and group runs, and install
the final count and writeback together with the surrounding zero bytes.
The slot and patch descriptors are read as four independent 32-bit fields.
Like the NEON writer, projected rows clear the independent tail before
patching, leaving just the first eight spare bytes for the final clear.
These changes do not affect the generated layout, the active operand count, or
the obligation to initialize the spare lanes. This includes the outlined
reader for legacy and VEX prefixes. The selection runs on handle configuration, not
for each instruction. It does not depend on the ISA of the input or
change the text reader. Independently, on the same platform with AVX-512BW,
AVX-512VL and BMI2, a 32- or 64-bit scan can store just the decoded bytes
with a 128-bit masked store. A reused instruction keeps its previous bytes
past the new length. With AVX2 and BMI2 but without masked
stores, both scans can use the existing byte merge. The 64-bit reader
selects the primary and escaped opcode maps separately in this case.
Short inputs and misses use the existing reader.
For these x86-64 scans the generator indexes prefixed banks directly
by the low four bits of the REX byte. The unprefixed bank is last.
This removes an addition before the plan lookup. Other targets retain
their existing bank order.

For text-free scans with a full read window, `x86_word_scan` projects
the existing ID trees into length and ID tables. It checks the ModR/M
and SIB combinations before reducing the length index to eleven bits.
A prefixed 0F entry must agree across all register extensions and ModR/M
bytes. In 64-bit mode, the same 66 0F projection can handle repeated
operand-size prefixes and a single segment override on memory forms.
The tree must be independent of the segment, and the longest address
and immediate must still fit in 15 bytes. A hit writes only the decoded
bytes and commits the cursor after the header. A miss writes nothing.
On Linux AArch64, a Clang build with SVE ACLE can select predicated
byte loads and stores for AMD64 scans at handle configuration time.
Require AT_HWCAP's SVE bit, not just compile-time support. Only lanes
below the decoded length are active; this does not assume a fixed
vector length. The ordinary reader remains available without SVE.

On Neoverse V3 the SVE scanner overlaps the two bounded primary plan
and address-length lookups with REX selection. It uses just the selected
plan for validation and treats an escaped opcode separately. MIDR_EL1
is read only with HWCAP_CPUID, for scheduling only: both paths use
the same ISA and yield the same result after thread migration. Other
64-bit primary scans select the map before looking up the plan and
address length. In 32-bit mode the one-byte opcode and address-length
indices are known immediately. SSE2 hosts select both indices before
computing the length once. Other hosts use those fields directly and
replace the plan, ModR/M and length on a 0F escape. Only the selected
plan resolves an ID.
In a build with the x86 masked-store reader, the generator folds the
single REX byte into each nonempty 64-bit primary plan in the sixteen
REX banks. All scan variants in that build use the same table, including
the byte-merge fallback. The other builds keep the prefix contribution
separate. Neither the no-REX bank nor 32-bit plans count a prefix.
The Intel masked 64-bit scan and the 64-bit
AVX2/BMI2 byte-merge path branch on 0F to use constant shifts for the two
candidate ModR/M positions. Other 64-bit scans retain branchless selection
for mixed maps except for the parallel primary lookup described above. Read the
address for a scan hit only after ID validation; do not move cursor
stores ahead of copying the instruction.
The VEX reader separates C5 (implicit map 1, W=0) from C4 (explicit map
and W) before extracting opcode and address fields at constant offsets.
The generator checks that every admitted selector of a map and opcode
has the same length rule. Only map 0F needs an opcode-indexed length
table: the generator verifies ModR/M for all admitted 0F38 and 0F3A
forms and an additional imm8 exactly for 0F3A. Compute length separately
from checking the register or memory form and the four inverted vvvv
bits. Only a nonzero ID commits a scan. Missing entries, short windows
and unsupported prefixes still use the full readers.

In the eight-backend build with both options, a bare AMD64 EVEX scan
miss can reuse the existing public EVEX ID and length reader. The reader
first excludes source-owned opcodes using the mapping layer's feature
bitset. It only runs with a full input window, text and detail disabled.
A rejected record, short buffer, or leading legacy prefix still follows
ordinary dispatch. The 64-bit verifier also checks EVEX register, memory,
mask and truncation cases against the ordinary iterator.

For bare EVEX register detail, the Intel iterator checks the live options
and callbacks before selecting the writer, including on a reused handle.
The writer still checks map, prefix, reserved sources, operand order and
immediate extent. It uses the generated vector register tokens for both
text and operand IDs. The masked-move and ordinary fallback callers check
the same live options before invoking it. AT&T keeps its own admission
and rounding rules. For bare EVEX memory detail the mixed Intel reader
passes the original byte count to the existing memory dispatcher. Register
extracts use the narrow-destination reader after a uniform-width lookup
miss. Text-only output can use these checked writers with a null detail
pointer. A retained detail buffer does not opt a text caller into detail
writes. Both paths retain the extension exclusions, and a declined record
still goes to the ordinary iterator without advancing the cursor.

Generate tables from a **separate ordinary build**. The generator queries
that build for operand images and text fragments, and shares the runtime
field extraction. This is a sampled derivation, not a proof of coverage.
After changes to x86 decoding, mapping, printing or public structures,
regenerate both modes and check against the ordinary reader. Do not edit
the generated files by hand.

```sh
for config in ref word; do
    opt=OFF
    if [ "$config" = word ]; then opt=ON; fi
    cmake -S . -B build-$config -DCMAKE_BUILD_TYPE=Release \
        -DCAPSTONE_ARCHITECTURE_DEFAULT=OFF -DCAPSTONE_X86_SUPPORT=ON \
        -DCAPSTONE_BUILD_SHARED_LIBS=OFF -DCAPSTONE_BUILD_STATIC_LIBS=ON \
        -DCAPSTONE_X86_WORD_TEMPLATES=$opt
done
cmake --build build-ref --target x86_templates
for bits in 32 64; do
    build-ref/x86_templates "$bits" "arch/X86/X86GenWordTemplates$bits.inc" --check
done
cmake --build build-word --target x86_word_scan
build-word/x86_word_scan arch/X86/X86GenWordScan.inc --check
cmake --build build-word --target x86_verify
for bits in 32 64; do
    build-word/x86_verify "$bits" --seed=12719
done
```

Omit `--check` to regenerate before rebuilding the candidate. Pass one or
more raw text sections after the bit width to verify every byte offset of
those inputs instead of the opcode sweep. The checker compares successful
records (including alias metadata, string tails and the complete x86 detail
region), success/failure, errors and cursor progress for scan, text and
text plus detail. Run the option-switching and private iterator unit tests
as well: they exercise input states not covered by a fixed-option handle.

### Disassembling process

Printers append text through the shared `SStream` helpers. In non-DIET builds with
GCC or Clang, `SStream_concat0` exposes compile-time string lengths at the call site. A token
that fits in an open stream without a pending markup close uses a fixed-length
copy; other writes retain the external helper, including truncation and index
repair. Empty strings remain no-ops. For `SStream_concat0`, DIET and other
compilers retain the external helper. This constant-token specialization applies
to generated printers without changing their tables or the translator.

Two-string groups use `SStream_concat2` with the default system formatter.
Both strings are appended with one markup close, including empty strings;
truncation and stream flags match the original `%s%s` call. Custom formatters
receive that original format and both arguments in one call. DIET, kernel and
custom-runtime configurations retain the formatting path. The C++ translator's
`StreamOperations` patch emits this helper for groups of exactly two strings,
including ARM and AArch64 register names; other group sizes keep their existing
callback boundaries.

Decimal 64-bit magnitudes use `SStream_concat_dec64` with the default system
formatter. It writes digits directly, preserving bounded appends, markup closure
and stream state; one-digit values need no division. Custom formatters retain
the original `PRIu64` format and argument, including the literal negative sign.
The shared 64-bit number and expression printers and x86 Intel/MASM immediate
printers use this helper. Narrower and composite format strings keep their
original callback contract.

Single-digit x86 memory scales also append their complete Intel/MASM or AT&T
token directly. Custom formatters and larger values retain the original single
composite format call, preserving callback arguments, order and stream state.

Generated alias printers append the mnemonic prefix through
`SStream_concat0_substr`. The prefix contains no NUL bytes and comes from a
static table separate from the stream. With the default system malloc/free
hooks, this copies the bounded prefix directly, including the usual truncation
and markup handling. Custom allocator hooks retain the temporary allocation,
copy, append and free in their original order, even for empty or closed streams.
The owning emitter is `PrinterCapstone::asmWriterEmitPrintAliasInstrBody` in
the source-built NeverSight LLVM generator branch described by Auto-Sync.

In mixed-architecture Clang builds, AArch64 and non-DIET MIPS resolve
printed alias IDs through their generated mnemonic tries in `AliasMapping.c`.
The existing printer call shape is retained. Both dedicated-backend lookup
and the isolated implementation share `MappingAlias.h`, which owns mnemonic
terminators, the 15-byte lookup limit and the no-alias result. Only the private
isolated parser uses `minsize` to keep the traversal compact. On ELF its code
and tables use separate sections. The implementation is compiled only when
an enabled backend calls it; other compilers and dedicated trie builds keep
their existing dispatch. `suite/synctools/alias_mnemonic_trie.py --check`
verifies the generated tables against the canonical alias-name maps.

In the Linux x86-64 mixed Clang Release build, the AArch64 printer
runs the closed canonical pass after an alias when real operand details
are requested or custom formatting or allocation hooks can observe the
pass. Ordinary alias text with default hooks is complete after the
visible pass. The alias printer keeps the original stack frame active
for formatting and allocator callbacks.

The final public-output copy combines mnemonic extraction and the internal
`|` prefix separator conversion. It retains the full output-buffer clearing,
postprinter ordering and custom mnemonic replacement; the general stream
extraction helper retains its original behavior. Mnemonic copying stops at the
public array limit, then consumes any remaining token before locating operands.
For the private default-runtime x86 stream, the finalizer reuses the exact text
extent and performs bounded copies instead of scanning each operand character.
This eligibility is selected before printing: a custom formatter can restore
`vsnprintf` while returning a count beyond its first NUL. Assembly shortcuts and
custom postprinters retain text-based copying. Other architectures, DIET and
custom-runtime streams keep the generic operand loop.

There are two steps in disassembling an instruction.

1. Decoding bytes to a `MCInst`.
2. Decoding the assembler string for the `MCInst` AND mapping it to a `cs_insn` in the same step.

Here is a boiled down explanation about these steps.

**Step 1**

```
                                                                 ARCH_LLVM_getInstr(
                                     ARCH_getInstr(bytes)   ┌───┐   bytes)           ┌─────────┐            ┌──────────┐
                                    ┌──────────────────────►│ A ├──────────────────► │         ├───────────►│          ├────┐
                                    │                       │ R │                    │ LLVM    │            │ LLVM     │    │ Decode
                                    │                       │ C │                    │         │            │          │    │ Instr.
                                    │                       │ H │                    │         │decode(Op0) │          │◄───┘
┌────────┐ disasm(bytes) ┌──────────┴──┐                    │   │                    │ Disass- │ ◄──────────┤ Decoder  │
│CS Core ├──────────────►│ ARCH Module │                    │   │                    │ embler  ├──────────► │ State    │
└────────┘               └─────────────┘                    │ M │                    │         │            │ Machine  │
                                    ▲                       │ A │                    │         │decode(Op1) │          │
                                    │                       │ P │                    │         │ ◄──────────┤          │
                                    │                       │ P │                    │         ├──────────► │          │
                                    │                       │ I │                    │         │            │          │
                                    │                       │ N │                    │         │            │          │
                                    └───────────────────────┤ G │◄───────────────────┤         │◄───────────┤          │
                                                            └───┘                    └─────────┘            └──────────┘
```

In the first decoding step the instruction bytes get forwarded to the
decoder state machine.
After the instruction was identified, the state machine calls decoder functions
for each operand to extract the operand values from the bytes.

The disassembler and the state machine are equivalent to what `llvm-objdump` uses
(in fact they use the same files, except we translated them from C++ to C).

**Step 2**

```
                                      ARCH_printInst(        ARCH_LLVM_printInst(
                                         MCInst,                MCInst,
                                         asm_buf)      ┌───┐    asm_buf)         ┌────────┐            ┌──────────┐
                                      ┌───────────────►│ A ├───────────────────► │        ├───────────►│          ├──────┐
                                      │                │ R │                     │ LLVM   │            │ LLVM     │      │ Decode
                                      │                │ C │                     │        │            │          │      │ Mnemonic
                                      │                │ H │ add_cs_detail(Op0)  │        │ print(Op0) │          │◄─────┘
                                      │                │   │ ◄───────────────────┤        │ ◄──────────┤          │
           printer(MCInst,            │                │   ├───────────────────► │        ├──────────► │ Asm-     │
┌────────┐         asm_buf)┌──────────┴──┐             │   │                     │ Inst   │            │ Writer   │
│CS Core ├────────────────►│ ARCH Module │             │   │                     │ Printer│            │ State    │
└────────┘                 └─────────────┘             │ M │                     │        │            │ Machine  │
                                      ▲                │ A │ add_cs_detail(Op1)  │        │ print(Op1) │          │
                                      │                │ P │ ◄───────────────────┤        │ ◄──────────┤          │
                                      │                │ P ├───────────────────► │        ├──────────► │          │
                                      │                │ I │                     │        │            │          │
                                      │                │ N │                     │        │            │          │
                                      └────────────────┤ G │◄────────────────────┤        │◄───────────┤          │
                                                       └───┘                     └────────┘            └──────────┘
```

The second decoding step passes the `MCInst` and a buffer to the printer.

After determining the mnemonic, each operand is printed by using
functions defined in the `InstPrinter`.

Each time an operand is printed, the mapping component is called
to populate the `cs_insn` with the operand information and details.

Again the `InstPrinter` and `AsmWriter` are translated code from LLVM,
so they mirror the behavior of `llvm-objdump`.


### Mixed operand storage

`CAPSTONE_MIXED_NATIVE_OPERANDS` is independent of the x86 templates.
The eight-backend static target includes SPARC and Xtensa, so the
six-backend rule cannot be applied to the whole target. Check the live
decoder, ID mapper, printer and absence of a post-printer for ARM, AArch64,
PowerPC and RISC-V. These decoders initialize each active operand. Initialize
the first operand and all metadata as usual; keep the full clear for
substituted callbacks, SPARC and Xtensa. MIPS and x86 keep their own rules.
The live callback check selects the scan reader in the same switch. A
zero ID falls through to the built-in decoder. A substituted callback
requires full initialization, even when its input matches a scan leaf.
The same check identifies three decoders that already install the public
ID: ARM, AArch64 and PowerPC. Skip their empty ID callbacks, not the
RISC-V mapper or a replacement mapper. The printer can still set an alias ID.

Only these built-in printers with the standard formatter and allocators may
start with an empty private stream instead of a cleared tail. Keep using the
visible string after alias rewrites. Do not infer its length from the stream
index or change the initialization of public records. When neither a
post-printer nor a cursor-based copy needs the trimmed stream, split
directly at the first nonblank byte instead of moving the buffer.

For Thumb, the fixed-width generator finds the largest five-bit prefix
that can reach a decode attempt in any 16-bit table. Above that range
the reader skips all three 16-bit probes, not the four-byte input check
or any 32-bit decode, IT, or VPT handling. Thumb predicate insertion
locates the first scalar and vector predicates in one pass over the full
descriptor. Clamp the vector insertion position to the *new* operand
count after inserting any scalar predicate. IT/VPT state advances once,
even when the instruction is reported as a soft failure.

For ARM and Thumb the mixed reader uses the dedicated printer's operand
defaults and literal writers. Copy the defaults for **all** public operands,
including invalid lanes, rather than clearing and initializing the same
storage twice. Empty markup, punctuation and positive imm12 suffixes can
avoid formatted appends only under the existing per-write checks. Custom
formatters must still observe the original format strings and arguments.
The mixed ARM and AArch64 printers inline the same disabled-markup
policy without bypassing the stream writes. A disabled
tag still terminates the stream, and a custom formatter can give an empty
tag visible text. Append pairs of strings with one markup close. ARM shift
counts stay decimal, even when ordinary immediates use hex. RISC-V can
skip opening an immediate or branch target tag only on unmarked streams.

For ordinary predicates, pass the condition already read by the printer to
the same detail writer as the mandatory forms. Check both the current
detail option and the alias operand selection before writing. Reuse the
checked operand pointer only until its operand count changes.
In the mixed reader, the ARM and PowerPC mappers inline the same
bounds-checked operand accessor as the other readers. PowerPC also uses
the shared alias-detail decision inline. For a fresh PowerPC record,
copy up to two entries per implicit list directly, in order, without
overwriting unused slots. Fall back to the common append operations for
longer lists or existing entries. Derive CR0 from the resulting writes.
ARM skips empty generated
lists and installs a single register or group in an empty list directly.
Keep the general append path for longer or prepopulated lists. Check
for flag updates after implicit writes, including writes already present.

AArch64 initializes the nonzero operand defaults after the full detail clear;
it need not clear each operand again. Its mixed operand mapper inlines the
same checked slot accessor as the out-of-line definition, preserving the
null and signed index checks. Its short register names retain the
formatter and markup guards. In the mixed reader both ARM and AArch64 test
the live alias detail selection inline. The operand mapper can use the
declared access directly when the tied-operand index is empty. A nonempty
index is only an upper bound: keep both tie checks, even for an operand
above that bound, since it can be the target of a lower-numbered slot.

RISC-V reuses the indexed operand mapping for type and access unless
the operand is tied. The mixed mapper inlines the same bounded slot
accessor as the standalone function. It starts a fresh group list with
the first two distinct nonzero entries, keeping the general deduplicating
append for longer lists and instruction-specific groups. The mixed Release RISC-V
printer inlines the generated expansion and the checked operand copies
into its local MCInst. This keeps the expansion and consumption of the
same operands in one function.
It sees the normal register-class lookup and membership checks inline so
that repeated checks on a shared operand can be eliminated.
As in the dedicated printer, a two-character GPR name goes through the
bounded append helper; markup and closed streams retain their checks.
Both printers test the detail
view before entering the operand mapper. These optimizations do not remove
any public operand slots or change their initialization.

With text and detail disabled and the built-in callbacks in place, the
eight-backend reader resolves unconditional scan leaves before initializing
an MCInst. The same opcode-indexed maps supply the public IDs. This covers
little-endian A64 immediates (including integer STR/LDR with unsigned
scaled offsets and MOVZ), shifted-register ORR, A32 branches and
immediates, and Thumb halfwords outside IT/VPT blocks. The W-register
forms reject the upper half of the shift and halfword ranges. A32
word and byte transfers with immediate offsets require no writeback,
no PC operand and a condition other than 15. For Thumb, the high byte
also selects immediate LSR/ASR, low-register ADD/SUB, register-offset
loads/stores and conditional branches through condition 13. IT/VPT, UDF
and SVC remain with the decoder.
PowerPC 64-bit little-endian scans accept ADDI/ADDIS,
non-update integer D-form loads/stores and branches selected by AA/LK.
In DS form, only the LD, STD and LWA leaves with the corresponding low
two bits are unconditional. Update forms and STQ stay in the decoder.
Base RV32 and RV64 use generated unconditional rows and, with C enabled,
the compressed scan rules. The mixed scanner distinguishes C.JAL from
C.ADDIW by XLEN, and C.ADDI16SP from C.LUI by the destination. It also
recognizes C.ANDI and non-hint RV64 C.SLLI. Reserved immediates and
zero-register hints still go to the decoder. Other modes, uncertain encodings and short
buffers still take the full path.
The mixed_scan test compares the public iterator with a forwarding
callback that requires the ordinary operand decoder.

After printing a PowerPC alias, the mixed reader visits the canonical
operands on the closed stream only when real instruction detail is active.
Two- and three-character register names use the checked short append after
syntax-specific prefix handling. Longer names keep the general writer.

PowerPC uses the dedicated decoder's primary dispatch. Read the first
word once in target byte order. Only major opcodes admitted by the
generated prefix or extension tables need the corresponding feature and
decode checks. The extension order and ordinary decoder stay unchanged.
Use the same opcode-indexed mapping as implicit effects for the public
ID, checking the row before use and retaining the generic fallback.
