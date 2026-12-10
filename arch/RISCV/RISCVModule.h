/* Capstone Disassembly Engine */
/* By Shawn Chang <citypw@gmail.com>, HardenedLinux@2018 */

#ifndef CS_RISCV_MODULE_H
#define CS_RISCV_MODULE_H

#include "../../utils.h"

cs_err RISCV_global_init(cs_struct *ud);
#if defined(CAPSTONE_RISCV_ONLY) || defined(RISCV_MIXED_UNCONDITIONAL_OPCODES)
void RISCV_selectScanDecoder(cs_struct *handle);
#endif
cs_err RISCV_option(cs_struct *handle, cs_opt_type type, size_t value);

#endif
