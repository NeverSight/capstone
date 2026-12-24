/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include "cs_priv.h"

#if defined(CAPSTONE_MIXED_CONSTRUCTED_OPERANDS) && defined(__clang__)
/* The mixed decoder calls this for ARM, AArch64, PowerPC and RISC-V.
 * Each decoder constructs its active operands before reading them. */
#if defined(__ELF__)
__attribute__((section(".cs_mcinst_storage_text")))
#elif defined(__APPLE__)
__attribute__((section("__TEXT,__cs_mcinst,regular,pure_instructions")))
#endif
CAPSTONE_INTERNAL void MCInst_InitConstructedOperands(MCInst *inst, cs_arch arch)
{
	MCInst_InitStorage(inst, arch, false);
}
#endif

#ifdef CAPSTONE_MIXED_NATIVE_OPERANDS
#include "arch/AArch64/AArch64Mapping.h"
#include "arch/ARM/ARMMapping.h"
#include "arch/PowerPC/PPCMapping.h"
#include "arch/RISCV/RISCVLinkage.h"
#include "arch/RISCV/RISCVMapping.h"

/* The same built-in decoders as in the smaller mixed target construct
 * active operands before use. Other backends and replacement callbacks
 * retain the fully initialized operand array. */
CAPSTONE_INTERNAL bool MCInst_UsesConstructedOperands(const cs_struct *handle)
{
	if (handle->post_printer)
		return false;
	switch (handle->arch) {
	case CS_ARCH_ARM:
		return handle->disasm == ARM_getInstruction &&
		       handle->printer == ARM_printer &&
		       handle->insn_id == ARM_get_insn_id;
	case CS_ARCH_AARCH64:
		return handle->disasm == AArch64_getInstruction &&
		       handle->printer == AArch64_printer &&
		       handle->insn_id == AArch64_get_insn_id;
	case CS_ARCH_PPC:
		return handle->disasm == PPC_getInstruction &&
		       handle->printer == PPC_printer &&
		       handle->insn_id == PPC_get_insn_id;
	case CS_ARCH_RISCV:
		return handle->disasm == RISCV_LLVM_getInstruction &&
		       handle->printer == RISCV_LLVM_printInstruction &&
		       handle->insn_id == RISCV_get_insn_id;
	default:
		return false;
	}
}
#endif
