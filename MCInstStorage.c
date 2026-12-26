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

/* Check the live callbacks and select the matching ID reader together.
 * A miss still needs ordinary decoding, including predicate state. */
CAPSTONE_INTERNAL unsigned MCInst_MixedScan(const cs_struct *handle,
					    const uint8_t *code, size_t size,
					    uint16_t *length, bool scan)
{
	if (handle->post_printer)
		return CS_MIXED_FULL_INIT;
	switch (handle->arch) {
	case CS_ARCH_ARM:
		if (handle->disasm != ARM_getInstruction ||
		    handle->printer != ARM_printer ||
		    handle->insn_id != ARM_get_insn_id)
			break;
		return scan ? ARM_scanID(handle, code, size, length) : 0;
	case CS_ARCH_AARCH64:
		if (handle->disasm != AArch64_getInstruction ||
		    handle->printer != AArch64_printer ||
		    handle->insn_id != AArch64_get_insn_id)
			break;
		return scan && size >= 4 && handle->mode == CS_MODE_ARM ?
			       AArch64_scanID(code) :
			       0;
	case CS_ARCH_PPC:
		if (handle->disasm != PPC_getInstruction ||
		    handle->printer != PPC_printer ||
		    handle->insn_id != PPC_get_insn_id)
			break;
		return scan && size >= 4 && handle->mode == CS_MODE_64 ?
			       PPC_scanID(code) :
			       0;
	case CS_ARCH_RISCV:
		if (handle->disasm != RISCV_LLVM_getInstruction ||
		    handle->printer != RISCV_LLVM_printInstruction ||
		    handle->insn_id != RISCV_get_insn_id)
			break;
		return scan ? RISCV_scanID(handle, code, size, length) : 0;
	default:
		break;
	}
	return CS_MIXED_FULL_INIT;
}
#endif
