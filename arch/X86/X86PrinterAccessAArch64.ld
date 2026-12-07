/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

/* Put the optional helper after the established read-only data in the
 * existing executable load, ahead of the writable segment. */
SECTIONS
{
  .cs_x86_att_records ALIGN(16) :
  {
    *(.cs_x86_operand_access_text)
    *libcapstone_x86_printer_access.a:(.text .text.*)
    *(.cs_x86_att_short_record_text)
    *(.cs_x86_att_forms_text)
    *(.cs_x86_att_record_text)
    *(.cs_x86_att_shift_text)
    *(.cs_x86_att_move_text)
    *(.cs_x86_att_alu_text)
    *(.cs_x86_att_miss_text)
    *(.cs_x86_operand_access_rodata)
    *libcapstone_x86_printer_access.a:(.rodata .rodata.*)
    *(.cs_x86_att_index_rodata)
    *(.cs_x86_att_before_riscv)
    *(.cs_x86_att_record_data)
    *(.cs_x86_att_shift_data)
    *(.cs_x86_att_alu_data)
  }
  .cs_riscv_alias_match :
  {
    *(.cs_riscv_alias_match_text)
  }
  .cs_mips_alias_match :
  {
    *(.cs_mips_alias_match_text)
    *libcapstone.a:MipsAliasMatch.c.o(.rodata .rodata.*)
  }
  .cs_aarch64_register_append :
  {
    *(.cs_aarch64_register_append_text)
  }
}
INSERT AFTER .eh_frame;
