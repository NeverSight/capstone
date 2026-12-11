/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#pragma clang section text = ".cs_arm_detail_init_text" rodata = ".cs_arm_detail_init_rodata"

#include "ARMDecodeMapped.h"
#include "../AArch64/AArch64DecodeMapped.h"

#ifdef MIPS_MIXED_CLASSIC_SCAN
#include "../Mips/MipsMapping.h"
#endif

#ifdef RISCV_MIXED_UNCONDITIONAL_OPCODES
#include "../RISCV/RISCVModule.h"
#endif

cs_err CAPSTONE_API __real_cs_option(csh, cs_opt_type, size_t);

static bool ARM_getInstructionDetail(csh handle, const uint8_t *code, size_t code_len,
				     MCInst *instr, uint16_t *size, uint64_t address,
				     void *info)
{
	if (detail_is_set(instr)) {
		static const cs_arm_op empty = {
			.type = ARM_OP_INVALID,
			.vector_index = -1,
			.neon_lane = -1,
		};
		cs_detail *detail = get_detail(instr);
		memset(detail, 0, offsetof(cs_detail, arm) + offsetof(cs_arm, operands));
		detail->arm.cc = ARMCC_UNDEF;
		detail->arm.vcc = ARMVCC_None;
		for (size_t i = 0; i < ARR_SIZE(detail->arm.operands); ++i)
			memcpy(&detail->arm.operands[i], &empty, sizeof(empty));
	}
	return ARM_decodeMappedInstruction(handle, code, code_len, instr, size, address, info);
}

CAPSTONE_INTERNAL cs_err CAPSTONE_API
#ifdef RISCV_MIXED_UNCONDITIONAL_OPCODES
__attribute__((noinline)) cs_option_with_arm_detail(csh handle, cs_opt_type type, size_t value)
#else
__wrap_cs_option(csh handle, cs_opt_type type, size_t value)
#endif
{
	cs_err err = __real_cs_option(handle, type, value);
	if (err == CS_ERR_OK && type == CS_OPT_DETAIL) {
		cs_struct *ud = (cs_struct *)(uintptr_t)handle;
		if (ud->arch == CS_ARCH_ARM &&
		    (ud->disasm == ARM_getInstruction || ud->disasm == ARM_getInstructionDetail))
			ud->disasm = ud->detail_opt ? ARM_getInstructionDetail : ARM_getInstruction;
		if (ud->arch == CS_ARCH_AARCH64 && (ud->disasm == AArch64_getInstruction ||
						   ud->disasm == AArch64_getInstructionDetail))
			ud->disasm = ud->detail_opt ? AArch64_getInstructionDetail : AArch64_getInstruction;
	}
	return err;
}

#ifdef RISCV_MIXED_UNCONDITIONAL_OPCODES
CAPSTONE_INTERNAL __attribute__((nouwtable, section(".cs_riscv_mixed_scan_text"))) cs_err CAPSTONE_API
#ifdef ARM_MIXED_A32_SCAN
cs_option_with_riscv_scan(csh handle, cs_opt_type type, size_t value)
#else
__wrap_cs_option(csh handle, cs_opt_type type, size_t value)
#endif
{
	cs_err err = cs_option_with_arm_detail(handle, type, value);
	if (err == CS_ERR_OK &&
	    (type == CS_OPT_TEXT || type == CS_OPT_DETAIL || type == CS_OPT_MODE)) {
		cs_struct *ud = (cs_struct *)(uintptr_t)handle;
		if (ud->arch == CS_ARCH_RISCV)
			RISCV_selectScanDecoder(ud);
	}
	return err;
}
#endif

#ifdef ARM_MIXED_A32_SCAN
CAPSTONE_INTERNAL __attribute__((nouwtable, section(".cs_arm_mixed_scan_text"))) cs_err CAPSTONE_API
#ifdef MIPS_MIXED_CLASSIC_SCAN
cs_option_with_arm_scan(csh handle, cs_opt_type type, size_t value)
#else
__wrap_cs_option(csh handle, cs_opt_type type, size_t value)
#endif
{
	/* Restore ordinary ARM selection before the detail wrapper can install
	 * ARM_getInstructionDetail when leaving the pure decoder. */
	if (handle && type == CS_OPT_DETAIL && value != CS_OPT_OFF) {
		cs_struct *ud = (cs_struct *)(uintptr_t)handle;
		if (ud->arch == CS_ARCH_ARM)
			ARM_restoreA32Decoder(ud);
	}
	const cs_err err = cs_option_with_riscv_scan(handle, type, value);
	if (err == CS_ERR_OK &&
	    (type == CS_OPT_TEXT || type == CS_OPT_DETAIL || type == CS_OPT_MODE)) {
		cs_struct *ud = (cs_struct *)(uintptr_t)handle;
		if (ud->arch == CS_ARCH_ARM)
			ARM_selectA32ScanDecoder(ud);
	}
	return err;
}
#endif

#ifdef MIPS_MIXED_CLASSIC_SCAN
CAPSTONE_INTERNAL __attribute__((nouwtable, section(".cs_mips_mixed_scan_text"))) cs_err CAPSTONE_API
#ifdef CAPSTONE_AARCH64_MIXED_SCAN
__attribute__((noinline)) cs_option_with_mips_scan(csh handle, cs_opt_type type, size_t value)
#else
__wrap_cs_option(csh handle, cs_opt_type type, size_t value)
#endif
{
	const cs_err err = cs_option_with_arm_scan(handle, type, value);
	if (err == CS_ERR_OK &&
	    (type == CS_OPT_MODE || type == CS_OPT_TEXT || type == CS_OPT_DETAIL)) {
		cs_struct *ud = (cs_struct *)(uintptr_t)handle;
		if (ud->arch == CS_ARCH_MIPS)
			Mips_selectScanDecoder(ud);
	}
	return err;
}
#endif

#ifdef CAPSTONE_AARCH64_MIXED_SCAN
CAPSTONE_INTERNAL __attribute__((nouwtable, section(".cs_aarch64_mixed_scan_text"))) cs_err CAPSTONE_API
__wrap_cs_option(csh handle, cs_opt_type type, size_t value)
{
	cs_struct *ud = (cs_struct *)(uintptr_t)handle;
	if (type == CS_OPT_DETAIL && value != CS_OPT_OFF &&
	    ud && ud->arch == CS_ARCH_AARCH64)
		AArch64_restoreScanDecoder(ud);
	const cs_err err = cs_option_with_mips_scan(handle, type, value);
	if (err == CS_ERR_OK &&
	    (type == CS_OPT_MODE || type == CS_OPT_TEXT || type == CS_OPT_DETAIL) &&
	    ud->arch == CS_ARCH_AARCH64)
		AArch64_selectScanDecoder(ud);
	return err;
}
#endif
