<!--
Copyright © 2022 Rot127 <unisono@quyllur.org>
SPDX-License-Identifier: BSD-3
-->

# Architecture updater - Auto-Sync

`Auto-Sync` is the architecture update tool for Capstone.
Because the architecture modules of Capstone use mostly code from LLVM,
we need to update this part with every LLVM release. `Auto-Sync` helps
with this synchronization between LLVM and Capstone's modules by
automating most of it.

Please refer to [intro.md](intro.md) for an introduction about this tool.

## Install

#### Setup Python environment and Tree-sitter

```
cd <root-dir-Capstone>
# Python version must be at least 3.11
sudo apt install python3-venv
# Setup virtual environment in Capstone root dir
python3 -m venv ./.venv
source ./.venv/bin/activate
```

#### Install Auto-Sync framework

```
cd suite/auto-sync/
pip install -e .
```

#### Clone Capstones LLVM fork and build `llvm-tblgen`

The NeverSight generator branch carries the Capstone emitters and their DIET
fixes. Use this source branch when regenerating this fork's tables:

```bash
git clone --single-branch --branch codex/capstone-diet-generator https://github.com/NeverSight/llvm-project.git <capstone-root>/suite/auto-sync/vendor/llvm_root/
cd <capstone-root>/suite/auto-sync/vendor/llvm_root/
mkdir build
cd build
cmake -G Ninja -DCMAKE_BUILD_TYPE=Release ../llvm
cmake --build . --target llvm-tblgen --config Release
cd <capstone-root>/suite/auto-sync/
```

Alias printing helpers and operand predicate helpers must be excluded as whole
functions in DIET builds, including their declarations. An alias printer with
no aliases must still return `false`. The TableGen regression is
`llvm/test/TableGen/AsmWriterCapstoneDiet.td`; the C++ translator's class
declaration test covers the corresponding forward declarations.

Keep all 32 entries of the generated MSACtrl register class decodable in
`DecodeMSACtrlRegisterClass`. CFCMSA and CTCMSA encode five-bit selectors,
including reserved registers. The `mips_msa_control` unit test checks the
register operand in both byte orders.

Retain the `Mips16DisassemblerExtension.h` include after the byte readers and
its MIPS16 dispatch in `getInstruction`, immediate/branch
operand callbacks in `MipsDisassembler.c`, and T-branch routing in
`MipsInstPrinter.c` when running the Differ. The imported MIPS16 descriptions
do not yet distinguish these widths, scales and overlapping shift patterns.
`unit_mips16_immediates`, `unit_mips16_word_order` and
`unit_mips16_memory_calls` check this boundary; no
generated `.inc` is patched for these corrections.

#### Install `llvm-mc` and `FileCheck`

Additionally, we need `llvm-mc` and `FileCheck` to generate our regression tests.
You can build it, but it will take a lot of space on your hard drive.
You can also get the binaries [here](https://releases.llvm.org/download.html) or
install it with your package manager (usually something like `llvm-18-dev`).
Just ensure it is in your `PATH` as `llvm-mc` and `FileCheck` (not as `llvm-mc-18` or similar though!).

## Architecture

Please read [ARCHITECTURE.md](https://github.com/capstone-engine/capstone/blob/next/docs/ARCHITECTURE.md) to understand how `Auto-Sync` works.

This step is essential! Please don't skip it.

## Update an architecture

Updating an architecture module to the newest LLVM release, is only possible if it uses `Auto-Sync`.
Not all arch-modules support `Auto-Sync` yet.

Check if your architecture is supported.

```
ASUpdater -h
```

Run the updater

```
ASUpdater -a <ARCH>
```

## Update procedure

1. Run the `ASUpdater` script.
2. Compare the functions in `<ARCH>DisassemblerExtension.*` to LLVM (search the function names in the LLVM root)
and update them if necessary (some architectures don't have this file).
3. Try to build Capstone and fix the build errors.

After updating ARM, AArch64, ARC, RISC-V, LoongArch, SPARC, PowerPC, MIPS, SystemZ, TriCore or Xtensa, run
`python3 suite/synctools/fixed_len_decoder.py` from the repository root, then
run it with `--check`. This derives the direct decoder from the updated tables.
If the interpreter fingerprint changed, review its state transitions and update
the lowering before accepting the new fingerprint. The translator retains both
the original table include and the generated direct-decoder include.
The generator also checks the C input width separately from the encoded table
width, including PowerPC prefixed instructions, NanoMIPS 48-bit words and
SystemZ's shared 64-bit input for all three instruction lengths. Xtensa's
table calls share the generated 64-bit `_3` helper; the translator preserves
that choice instead of inferring a helper suffix from the encoded width.
TriCore emits direct branches only when
`CAPSTONE_TRICORE_DIRECT_DECODER` selects the dedicated build. Retain
that guard around the short-width admission during the Differ step.

After regenerating the AArch64 assembly writer or translating its printer,
run `python3 suite/synctools/aarch64_register_names.py`. Run it again with
`--check` to verify short register spellings against the default name pool.

When translating the PowerPC printer, retain the DIET return in the register
branch of `printOperand` after `PPC_add_cs_detail_0`. Run `unit_ppc_register_syntax`
in both full and DIET builds to verify register spelling and operand details.

After regenerating the MIPS assembly writer or translating its printer,
run `python3 suite/synctools/mips_register_names.py`. Use `--check` to
verify the short spellings, ABI aliases and combined dollar-prefix append.

After regenerating the SPARC assembly writer or translating its printer,
run `python3 suite/synctools/sparc_state_register_names.py`. Use `--check`
to verify the resolved V9 state names and their printer hook.

The legacy x86 operand-access tables are outside Auto-Sync. After regenerating
them, retain `suite/auto-sync/inc_patches/X86/01_test_accumulator_access.patch`
if the source still marks `TEST EAX, imm32` as writing EAX. Apply the patch
with `git apply` from the repository root and run `unit_x86_reg_access`;
it checks accumulator widths and ModR/M equivalents with Intel and AT&T printers.
Apply `suite/auto-sync/inc_patches/X86/02_scalar_move_flags.patch` if regenerated
SSE `MOVSS`/`MOVSD` rows incorrectly test DF. `unit_x86_reg_access` checks their
register and memory forms while retaining DF reads for string moves.
Apply `suite/auto-sync/inc_patches/X86/03_vector_compare_flags.patch` if regenerated
SSE `CMPPD`/`CMPPS`/`CMPSD`/`CMPSS` rows incorrectly modify arithmetic flags.
`unit_x86_reg_access` checks predicate aliases and retains the flag effects of
integer/string comparisons and `(U)COMISD`/`(U)COMISS`.
If regenerated `VMOVSS` or `VMOVSD` metadata loses operand accesses or AVX512
group membership, apply `suite/auto-sync/inc_patches/X86/04_scalar_vector_access.patch`,
regenerate the mapping counts with `python3 suite/synctools/x86_mapping_counts.py`,
and run `unit_x86_scalar_vector_access`.
The VEX `KMOVB/W/D/Q` memory-store rows are maintained by
`suite/auto-sync/inc_patches/X86/05_kmov_store_access.patch` and covered by
`unit_x86_kmask_access`.
The MOVD/MOVQ and VMOVD/VMOVQ memory access rows and MMX MOVQ public IDs
are maintained by `suite/auto-sync/inc_patches/X86/06_integer_vector_moves.patch` and covered by
`unit_x86_integer_vector_access`. Regenerate the legacy packed memory output with
`x86_simple_output --legacy-packed-memory` after updating these rows.

The SSE4.1 and VEX extraction memory destinations are maintained by
`suite/auto-sync/inc_patches/X86/07_extract_store_access.patch` and covered by
`unit_x86_integer_vector_access`.

The legacy, VEX, and EVEX half-vector memory transfer effects are maintained by
`suite/auto-sync/inc_patches/X86/08_half_vector_memory_access.patch` and covered by
`unit_x86_integer_vector_access`. Regenerate the Intel and AT&T PE32
`--plain-memory` and `--legacy-memory` outputs with `x86_vector_output`.

The EVEX packed and scalar floating-point comparison access rows are
maintained by `suite/auto-sync/inc_patches/X86/09_evex_float_compare_access.patch`
and covered by `unit_x86_reg_access` in Intel and AT&T syntax.

The EVEX VPTESTM and VPTESTNM operand access rows are maintained by
`suite/auto-sync/inc_patches/X86/10_evex_test_mask_access.patch`.
`unit_x86_reg_access` covers the destination, writemask and data sources.

The EVEX packed integer logical instructions with a writemask use
`suite/auto-sync/inc_patches/X86/11_evex_logical_mask_access.patch`.
`unit_x86_reg_access` covers register, memory and broadcast operands for both mask modes.

The EVEX ADD, SUB, MUL and DIV instructions with a writemask use
`suite/auto-sync/inc_patches/X86/12_evex_float_mask_access.patch`.
`unit_x86_reg_access` covers both mask modes and all four embedded rounding controls.

The packed EVEX ADD, SUB, MUL and DIV unmasked embedded-rounding forms use
`suite/auto-sync/inc_patches/X86/13_evex_float_unmasked_rounding_access.patch`.
`unit_x86_reg_access` covers the four rounding controls and both output paths.

The packed EVEX VGETEXPPS and VGETEXPPD forms use
`suite/auto-sync/inc_patches/X86/14_evex_getexp_packed_access.patch`.
`unit_x86_reg_access` covers register, memory, broadcast, SAE and mask variants.

The VEX and EVEX gather operand access rows use
`suite/auto-sync/inc_patches/X86/15_gather_operand_access.patch`.
`unit_x86_reg_access` covers every gather opcode, width, and both assembly syntaxes.

The masked EVEX VSHUFPS and VSHUFPD operand access rows use
`suite/auto-sync/inc_patches/X86/16_evex_shuffle_mask_access.patch`.
`unit_x86_reg_access` checks merging and zeroing, both vector inputs,
the writemask and the immediate in both assembly syntaxes.

The EVEX VSCATTER and VPSCATTER stores use
`suite/auto-sync/inc_patches/X86/17_evex_scatter_access.patch`.
The mask is read and updated as elements are stored. `unit_x86_reg_access`
checks memory, mask, vector source and VSIB address registers in both syntaxes.

The low byte of a PE32 SIMD register plan, like a memory plan, indexes
`att_output_forms` directly. Adding an access descriptor does not renumber
these plans. Regenerate `X86GenATT32VexRegister.inc` with
`suite/synctools/x86_att_register_records.c` if the register forms change.

When x86 operand access or flag effects change, rebuild the full x86 static
archive. Link `suite/synctools/x86_access_rows.c` directly against
`libcapstone.a` and write its output to `arch/X86/X86GenOpcodeAccess.inc`.
`unit_x86_opcode_access_rows` checks every index, operand byte and flag
against the canonical mapping.

When x86 opcode IDs, mapping rows, public instruction IDs or the registers that
an instruction's assembly names change, build the full and the reduced
(`CAPSTONE_X86_REDUCE`) x86 static archives. Link
`suite/synctools/x86_insn_lookup.c` against each, with the definitions of that
build, and write the output to `arch/X86/X86GenInsnLookup.inc` and
`arch/X86/X86GenInsnLookup_reduce.inc`. `unit_x86_insn_lookup` compares every
entry with the rows.

After regenerating the full AT&T writer or operand access rows, run
python3 suite/synctools/x86_att_register_forms.py and then run it with --check.

After changing `X86ImmSize.inc` or either `X86GenInstrInfo*.inc` enum, run
`python3 suite/synctools/x86_immediate_sizes.py`, then run it with `--check`.
The generated immediate-size lookup preserves the original metadata and uses
the separate opcode numbering of full and reduced builds.

After regenerating `X86GenAsmWriter*.inc`, run
`python3 suite/synctools/x86_mnemonic_sizes.py`, then
`python3 suite/synctools/x86_printer_dispatch.py`. Run both again with `--check`.
The second step restores the full Intel writer's short-path projection from its
original opcode tables and fragment bodies. Unexpected fragment control flow
requires review; the projection never infers a replacement instruction meaning.

## Post-processing steps

This update translates some LLVM C++ files to C.
Because the translation is not perfect (maybe it will some day)
you will get build errors if you try to compile Capstone.

The last step to finish the update is to fix those build errors by hand.

## Refactor an architecture

Not all architecture modules support `Auto-Sync` yet.
Here is an overview of the steps to add support for it.

<hr>

To refactor one of them to use `Auto-Sync` please follow the [RefactorGuide.md](RefactorGuide.md)

## Adding a new architecture

Adding a new architecture follows the same steps as above. With the exception that you need
to implement all the Capstone files from scratch.

Check out an `Auto-Sync` supporting architectures for guidance and open an issue if you need help.

## Additional details

### Overview updated files

This is a rough overview what files of an architecture are updated and where they are coming from.

**Files originating from LLVM** (Automatically updated)

These files are LLVM source files which were translated from C++ to C
Not all the listed files below are used by each architecture.
But those are the most common.

- `<ARCH>Disassembler.*`: Bytes to `MCInst` decoder.
- `<ARCH>InstPrinter.*` or `<ARCH>AsmPrinter.*`: `MCInst` to asm string decoder.
- `<ARCH>BaseInfo.*`: Commonly use functions and definitions.

`*.inc` files are exclusively generated by LLVM TableGen backends:

`*.inc` files for the LLVM component are named like this:
- `<ARCH>Gen*.inc` (note: no `CS` in the name)

Additionally, we generate more details for Capstone with `llvm-tblgen`.
Like enums, operand details and other things.

They are saved also to `*.inc` files, but have the `CS` in the name to make them distinct from the LLVM generated files.

- `<ARCH>GenCS*.inc`

**Capstone module files** (Not automatically updated)

Those files are written by us:

- `<ARCH>DisassemblerExtension.*` All kind of functions which are needed by the LLVM component, but could not be generated or translated.
- `<ARCH>Mapping.*`: Binding code between the architecture module and the LLVM files. This is also where the detail is set.
- `<ARCH>Module.*`: Interface to the Capstone core.

### Relevant documentation and troubleshooting

**LLVM file translation**

For details about the C++ to C translation of the LLVM files refer to `CppTranslator/README.md`.

**Generated .inc files**

Documentation about the `.inc` file generation is in the [llvm-capstone](https://github.com/capstone-engine/llvm-capstone) repository.

**Troubleshooting**

- If some features aren't generated and are missing in the `.inc` files, make sure they are defined as `AssemblerPredicate` in the `.td` files.

  Correct:
  ```
  def In32BitMode  : Predicate<"!Subtarget->isPPC64()">,
    AssemblerPredicate<(all_of (not Feature64Bit)), "64bit">;
  ```
  Incorrect:
  ```
  def In32BitMode  : Predicate<"!Subtarget->isPPC64()">;
  ```

**Formatting**

- If you make changes to the `CppTranslator` please format the files with `black` and `usort`
  ```
  pip3 install black usort
  python3 -m usort format src/autosync
  python3 -m black src/autosync
  ```

After updating an AArch64, Mips, PowerPC or Sparc alias mnemonic map, run
`python3 suite/synctools/alias_mnemonic_trie.py` to regenerate the recognition
table used in builds containing only these backends. The first map row for each
spelling supplies its public alias ID.
