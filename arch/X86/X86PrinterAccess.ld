/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

/* Keep PE32 scalar output separate from the decoder and access tables. */
SECTIONS
{
  .cs_x86_att_move_text :
  {
    *(.cs_x86_att_move_text)
  }
}
INSERT AFTER .fini;

/* The PE32 immediate writer and its records share a separate section. */
SECTIONS
{
  .cs_x86_att_shift :
  {
    *(.cs_x86_att_shift_text)
    *(.cs_x86_att_shift_data)
  }
}
INSERT AFTER .fini;

/* Keep the helper out of the existing backend code and data segments. */
SECTIONS
{
  .cs_x86_operand_access_text ALIGN(CONSTANT(COMMONPAGESIZE)) :
  {
    *(.cs_x86_operand_access_text)
    *libcapstone_x86_printer_access.a:(.text .text.*)
    *(.cs_x86_att_short_record_text)
    *(.cs_x86_att_before_riscv)
    /* Keep the register append entry at the original offset in the mixed ELF. */
    . = MAX(., 0x780);
    *(.cs_riscv_register_append_text)
    *(.cs_x86_att_forms_text)
    *(.cs_x86_att_record_text)
    /* Co-locate the small VEX memory and immediate selectors with operand
       lookup; do not grow the page-aligned opcode index or move ARM/PPC. */
    *(.cs_x86_att_vex_memory_rows)
    *(.cs_x86_vector_immediate_plans)
    /* The PE32 reader loads a 16-byte window from this mask. Keep
       the window with fixed-size data rather than at the code tail. */
    *(.cs_x86_att_record_mask_rodata)
  }
  .cs_x86_operand_access_rodata ALIGN(CONSTANT(COMMONPAGESIZE)) :
  {
    *(.cs_x86_operand_access_rodata)
    *libcapstone_x86_printer_access.a:(EXCLUDE_FILE (*X86ATT32PlainOutput.c.o) .rodata .rodata.*)
    *(.cs_x86_att_index_rodata)
    . = ALIGN(CONSTANT(COMMONPAGESIZE));
  }
  /* Keep the new writer beyond the established code and data addresses. */
  .cs_x86_att_alu :
  {
    *(.cs_x86_att_alu_text)
    *(.cs_x86_att_alu_data)
    /* Preserve the position of the existing scanner when private AT&T is linked. */
    KEEP(*(.cs_x86_att_extra_slot))
    *(.cs_x86_amd64_transfer_rows)
  }
  .cs_x86_pe32_scan :
  {
    *(.cs_x86_pe32_scan_text)
    *(.cs_x86_pe32_scan_rodata)
  }
  .cs_x86_att_evex :
  {
    *(.cs_x86_att_evex_text)
    *(.cs_x86_att_evex_rodata)
    *(.cs_x86_att_simd_text)
    *(.cs_x86_att_simd_rodata)
  }
  .cs_arm_detail_init :
  {
    *(.cs_arm_detail_init_text)
    *(.cs_arm_detail_init_rodata)
    *ARMDetailInit.c.o(.rodata .rodata.*)
  }
  .cs_x86_att32_lea :
  {
    *(.cs_x86_att32_lea_text)
    *(.cs_x86_att32_lea_rodata)
  }
  /* Keep the ARM detail entry at its established address. */
  .cs_x86_att_group1 :
  {
    *(.cs_x86_att_group1_text)
    *(.cs_x86_att_group1_rodata)
  }
  .cs_aarch64_detail_init :
  {
    *(.cs_aarch64_detail_init_text)
    *(.cs_aarch64_detail_init_rodata)
  }
  /* Keep indexed decoding and its access rows off the original code page. */
  .cs_x86_att_access_rows :
  {
    *(.cs_x86_att_record_data)
  }
  .cs_x86_att32_indexed :
  {
    *(.cs_x86_att32_indexed_text)
    *(.cs_x86_att32_indexed_rodata)
  }
  .cs_x86_att_vex2_codecs :
  {
    *(.cs_x86_att_vex2_codecs_text)
    *(.cs_x86_att_vex2_codecs_rodata)
    *(.cs_x86_amd64_mask_text)
    /* Keep the following readers at their original addresses. */
    . = . == 0 ? 0 : MAX(., 0x1240);
  }
  .cs_x86_att_legacy32 :
  {
    *(.cs_x86_att_legacy32_text)
    *(.cs_x86_att_legacy32_rodata)
    /* Retain the released offsets of the adjacent vector and alias readers. */
    . = . == 0 ? 0 : MAX(., 0x1d21);
  }
  .cs_x86_att_vex3_lanes :
  {
    *(.cs_x86_att_vex3_lanes_text)
    *(.cs_x86_att_vex3_lanes_rodata)
    /* Share the existing VEX extent without moving the AT&T reader. */
    *(.cs_x86_amd64_integer_text)
    *(.cs_x86_amd64_scalar_rows)
    /* Preserve the neighboring readers after separating the VEX3 writer. */
    . = . == 0 ? 0 : MAX(., 0x1300);
  }
  .cs_x86_att_evex_broadcast :
  {
    *(.cs_x86_att_evex_broadcast_text)
    *(.cs_x86_att_evex_broadcast_rodata)
  }
  .cs_x86_att_legacy_vector :
  {
    *(.cs_x86_att_legacy_vector_text)
    *(.cs_x86_att_legacy_vector_rodata)
    *libcapstone.a:X86ATTPlainEvexOutput.c.o(.rodata.cst16)
  }
  .cs_x86_att_miss :
  {
    *(.cs_x86_att_miss_text)
    *(.cs_x86_att_miss_rodata)
    *libcapstone.a:X86ATTPlainEvexOutput.c.o(.rodata)
    /* Preserve the neighboring alias entries when the AT&T iterator is linked. */
    . = DEFINED(X86_disasmIterATT64) ? MAX(., 0x7c4) : .;
  }
  .cs_riscv_alias_match :
  {
    *(.cs_riscv_alias_match_text)
  }
  .cs_x86_intel32_vector :
  {
    *(.cs_x86_intel32_dispatch_text)
    *(.cs_x86_i386_sse_leaf_text)
    /* Keep the following VEX readers at their established offset. */
    . = DEFINED(__wrap_X86_decodeRegisterFallback32) ? MAX(., 3760) : .;
    *(.cs_x86_intel32_vector_text)
    *(.cs_x86_intel32_vector_rodata)
    *libcapstone.a:X86Intel32VectorOutput.c.o(.rodata .rodata.*)
  }
  .cs_x86_att_plain32 :
  {
    *(.cs_x86_att_plain32_text)
    *(.cs_x86_att_plain32_rodata)
    *libcapstone_x86_printer_access.a:X86ATT32PlainOutput.c.o(.rodata .rodata.*)
  }
  .cs_mips_alias_match :
  {
    *(.cs_mips_alias_match_text)
    *libcapstone.a:MipsAliasMatch.c.o(.rodata .rodata.*)
  }
  .cs_x86_intel32_short_move :
  {
    *(.cs_x86_intel32_short_move_text)
    *(.cs_x86_intel32_short_move_rodata)
  }
  .cs_x86_legacy32_memory :
  {
    *(.cs_x86_intel32_legacy_memory_text)
    *(.cs_x86_intel32_legacy_memory_rodata)
    *(.cs_x86_att32_legacy_memory_rodata)
  }
  .cs_x86_intel32_vex_register :
  {
    *(.cs_x86_intel32_vex_register_text)
    *(.cs_x86_intel32_vex_register_rodata)
  }
  .cs_x86_scalar64_miss :
  {
    *(.cs_x86_scalar64_miss_text)
    *(.cs_x86_escaped_gpr64_text)
    *(.cs_x86_scalar64_miss_rodata)
    *(.cs_x86_escaped_gpr64_rodata)
    *libcapstone.a:X86ATT64ScalarMiss.c.o(.rodata .rodata.*)
    *libcapstone.a:X86Intel64ScalarMiss.c.o(.rodata)
    *libcapstone.a:X86NopMemory64.c.o(.rodata .rodata.*)
  }
  .cs_aarch64_register_append :
  {
    *(.cs_aarch64_register_append_text)
  }
  .cs_x86_intel32_word_shuffle :
  {
    *(.cs_x86_intel32_word_shuffle_text)
    *(.cs_x86_intel32_word_shuffle_rodata)
  }
  .cs_x86_att32_plain_memory :
  {
    *(.cs_x86_att32_plain_memory_text)
    *(.cs_x86_att32_plain_memory_rodata)
  }
  .cs_x86_att32_vzero :
  {
    *(.cs_x86_att32_vzero_text)
  }
  .cs_x86_att32_mmx :
  {
    *(.cs_x86_att32_mmx_text)
    *(.cs_x86_att32_mmx_rodata)
  }
  .cs_x86_i386_movd :
  {
    *(.cs_x86_i386_movd_text)
    *(.cs_x86_i386_movd_rodata)
  }
  .cs_x86_i386_vmovd :
  {
    *(.cs_x86_i386_vmovd_text)
  }
  .cs_x86_evex_fma :
  {
    *(.cs_x86_evex_fma_text)
    *(.cs_x86_evex_fma_rodata)
    *libcapstone.a:X86EvexFmaMemory64.c.o(.rodata .rodata.*)
  }
  .cs_x86_common_displacement :
  {
    *(.cs_x86_common_displacement_text)
  }
  .cs_x86_scalar64_register_miss :
  {
    /* The mixed reader uses the former scalar reserve for transfer
       code. Other callers keep the existing scalar data section. */
    *(.cs_x86_scalar64_register_reserve)
    *(.cs_x86_amd64_transfer_text)
    *(.cs_x86_scalar64_register_miss_rodata)
  }
  .cs_x86_legacy_transfer :
  {
    *(.cs_x86_legacy_transfer_data)
  }
  .cs_x86_vex_extra_transfer :
  {
    *(.cs_x86_vex_extra_transfer_text)
    *(.cs_x86_vex_extra_transfer_data)
  }
  .cs_x86_att32_register_add :
  {
    *(.cs_x86_att32_register_add)
  }
  .cs_x86_amd64_compare :
  {
    *(.cs_x86_amd64_compare_text)
    *(.cs_x86_amd64_compare_rodata)
    *libcapstone.a:X86Intel64ScalarMiss.c.o(.rodata.*)
  }
  .cs_x86_amd64_vector_entry :
  {
    *(.cs_x86_amd64_vector_entry)
  }
  .cs_x86_amd64_names_late :
  {
    *(.cs_x86_amd64_names_late)
  }
  .cs_x86_amd64_legacy_compare :
  {
    *(.cs_x86_scalar64_register_miss_text)
    *(.cs_x86_amd64_legacy_compare_text)
  }
  .cs_x86_amd64_simd_miss :
  {
    *(.cs_x86_amd64_simd_miss_rodata)
  }
  .cs_x86_i386_prefetch :
  {
    *(.cs_x86_i386_prefetch_text)
    *(.cs_x86_i386_prefetch_rodata)
  }
  .cs_x86_amd64_gather :
  {
    *(.cs_x86_amd64_gather_text)
    *(.cs_x86_amd64_gather_rodata)
  }
  .cs_x86_i386_movaps :
  {
    *(.cs_x86_i386_movaps_text)
    *(.cs_x86_i386_movaps_rodata)
  }
  .cs_x86_i386_vex_abs :
  {
    *(.cs_x86_i386_vex_abs_text)
  }
  .cs_x86_amd64_evex_fp_memory :
  {
    *(.cs_x86_amd64_evex_fp_memory_text)
    *(.cs_x86_amd64_evex_fp_memory_rodata)
  }
  .cs_ppc_public_id :
  {
    *(.cs_ppc_public_id_text)
  }
  .cs_x86_single_scan :
  {
    *(.cs_x86_single_scan_text)
    *(.cs_x86_single_scan_rodata)
    /* Share the compact EVEX register reader's section with the
       AMD64 vector fallbacks, not the final legacy-mode tables. */
    *(.cs_x86_amd64_index_text)
    *(.cs_x86_amd64_vex_text)
    *(.cs_x86_amd64_vex_rows)
    *(.cs_x86_amd64_register_text)
    . = . == 0 ? 0 : MAX(., 0x4690);
  }
  .cs_x86_pe32_fallback :
  {
    *(.cs_x86_pe32_fallback_text)
    *(.cs_x86_pe32_fallback_rodata)
    . += 16;
  }
  .cs_riscv_mixed_scan :
  {
    *(.cs_riscv_mixed_scan_text)
    *(.cs_riscv_mixed_scan_rodata)
  }
  .cs_x86_evex_normalize :
  {
    *(.cs_x86_evex_normalize_text)
    *(.cs_x86_evex_normalize_rodata)
  }
  .cs_x86_pe32_vex_entry :
  {
    *(.cs_x86_pe32_vex_entry_text)
  }
  .cs_arm_mixed_scan :
  {
    *(.cs_arm_mixed_scan_text)
    *(.cs_arm_mixed_scan_rodata)
  }
  .cs_x86_att_vex3_output :
  {
    *(.cs_x86_att_vex3_output_text)
    *(.cs_x86_att_vex3_output_rodata)
  }
  .cs_mips_mixed_scan :
  {
    *(.cs_mips_mixed_scan_text)
    *(.cs_mips_mixed_scan_rodata)
  }
  .cs_x86_amd64_repeat_scan :
  {
    *(.cs_x86_amd64_repeat_scan_text)
    *(.cs_x86_amd64_repeat_scan_rodata)
  }
  .cs_x86_implicit64 :
  {
    *(.cs_x86_implicit64_text)
    *(.cs_x86_implicit64_rodata)
  }
  .cs_aarch64_mixed_scan :
  {
    *(.cs_aarch64_mixed_scan_text)
  }
  .cs_x86_att_word_shuffle :
  {
    *(.cs_x86_att_word_shuffle_text)
    *(.cs_x86_att_word_shuffle_rodata)
  }
  .cs_x86_intel_embedded :
  {
    *(.cs_x86_intel_embedded_text)
  }
  .cs_thumb_mixed_scan :
  {
    *(.cs_thumb_mixed_scan_text)
    *(.cs_thumb_mixed_scan_rodata)
  }
  .cs_aarch64_closed_alias :
  {
    *(.cs_aarch64_closed_alias_text)
  }
  .cs_riscv_group_tail :
  {
    *(.cs_riscv_group_tail_text)
  }
  .cs_x86_early_evex_scan :
  {
    *(.cs_x86_early_evex_scan_text)
  }
  .cs_ppc_short_metadata :
  {
    *(.cs_ppc_short_metadata_text)
  }
  .cs_x86_ordinary_evex :
  {
    *(.cs_x86_ordinary_evex_text)
  }
  .cs_x86_att_access_order :
  {
    *(.cs_x86_att_access_order_text)
    *(.cs_x86_att_access_order_rodata)
  }
  .cs_riscv_compressed_scan :
  {
    *(.cs_riscv_compressed_scan_rodata)
  }
  .cs_x86_pe32_sse_scan :
  {
    *(.cs_x86_pe32_sse_scan_text)
  }
  /* Do not interleave standalone scan tables with other ISA readers. */
  .cs_x86_public_iter_text :
  {
    *(.cs_x86_public_amd64_text)
    *(.cs_x86_public_packed_scan_text)
  }
  .cs_x86_public_iter_rodata :
  {
    *(.cs_x86_public_packed_scan_rodata)
  }
  /* A text-only fallback must not displace the packed scan readers or tables. */
  .cs_x86_amd64_immediate :
  {
    *(.cs_x86_amd64_immediate_text)
  }
  .cs_x86_i386_accumulator :
  {
    *(.cs_x86_i386_accumulator_text)
  }
  .cs_x86_legacy16_text :
  {
    /* The scanner and its plans must not move with the printers. */
    *(.cs_x86_legacy16_scan_text)
    *(.cs_x86_legacy16_scan_rodata)
    *(.cs_x86_legacy16_text)
  }
  .cs_x86_legacy16_rodata :
  {
    *(.cs_x86_legacy16_rodata)
    *libcapstone.a:X86PublicPackedIterator.c.o(.rodata .rodata.*)
  }
  /* Keep the AMD64 AT&T miss writers out of shared ISA readers. */
  .cs_x86_att64_stack :
  {
    *(.cs_x86_att64_stack_text)
  }
  .cs_x86_att64_shift :
  {
    *(.cs_x86_att64_shift_text)
  }
  /* The scatter path must not displace shared scans or other ISA readers. */
  .cs_x86_amd64_scatter :
  {
    *(.cs_x86_amd64_scatter_text)
    *(.cs_x86_amd64_scatter_rodata)
  }
  /* Keep i386 register dispatch separate from shared vector readers. */
  .cs_x86_pe32_vex_register :
  {
    *(.cs_x86_pe32_vex_register_text)
  }
}
INSERT AFTER .bss;
