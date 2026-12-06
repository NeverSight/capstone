/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

/* Keep the helper out of the existing backend code and data segments. */
SECTIONS
{
  .cs_x86_operand_access_text ALIGN(CONSTANT(COMMONPAGESIZE)) :
  {
    *(.cs_x86_operand_access_text)
  }
  .cs_x86_operand_access_rodata ALIGN(CONSTANT(COMMONPAGESIZE)) :
  {
    *(.cs_x86_operand_access_rodata)
  }
}
INSERT AFTER .bss;
