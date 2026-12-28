/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include <stdio.h>
#include "../../MCInstrDesc.h"
#include "../../utils.h"

#ifdef WRITEBACK_TEST_ARM
#include "../../arch/ARM/ARMBaseInfo.h"
#include "../../arch/ARM/ARMMapping.h"
#define GET_INSTRINFO_MC_DESC
#include "../../arch/ARM/ARMGenInstrInfo.inc"
#include "../../arch/ARM/ARMGenWriteback.inc"
#endif

#ifdef WRITEBACK_TEST_RISCV
#include "../../arch/RISCV/RISCVBaseInfo.h"
#include "../../arch/RISCV/RISCVDisassembler.h"
#include "../../arch/RISCV/RISCVMapping.h"
#define GET_REGINFO_ENUM
#include "../../arch/RISCV/RISCVGenRegisterInfo.inc"
#define GET_INSTRINFO_MC_DESC
#include "../../arch/RISCV/RISCVGenInstrInfo.inc"
#include "../../arch/RISCV/RISCVGenWriteback.inc"
#endif

/* Native descriptor objects independently check the source projection. */
#ifdef WRITEBACK_TEST_ARM
static bool check(const MCInstrDescRow *descs, const uint8_t *flags,
		  size_t count, const char *arch)
{
	unsigned tied = 0;
	for (unsigned opcode = 0; opcode < count; ++opcode) {
		const MCInstrDesc desc = MCInstrDesc_get(opcode, descs, count);
		bool expected = false;
		for (unsigned i = 0; i < desc.NumOperands; ++i)
			expected |= MCOperandInfo_isTiedToOp(&desc.OpInfo[i]);
		if (expected != flags[opcode]) {
			fprintf(stderr, "%s projection mismatch %u\n", arch,
				opcode);
			return false;
		}
		tied += expected;
	}
	printf("%s: %zu descriptors equal, %u tied\n", arch, count, tied);
	return true;
}

#endif

#ifdef WRITEBACK_TEST_RISCV
/* Compare the stored operand indices as well as the visible detail flag.
 * Preserve earlier ties when the same MCInst is updated more than once. */
static bool checkRISCVWriteback(void)
{
	const unsigned count = ARR_SIZE(RISCVDescs.Insts);
	for (unsigned opcode = 0; opcode < count; ++opcode) {
		for (unsigned state = 0; state < 4; ++state) {
			cs_detail details[2] = { 0 };
			cs_insn insns[2] = { 0 };
			MCInst inst[2] = { 0 };
			for (unsigned i = 0; i < 2; ++i) {
				MCInst_setOpcode(&inst[i], opcode);
				memset(inst[i].tied_op_idx, -1, sizeof(inst[i].tied_op_idx));
				if (state & 1) {
					inst[i].tied_op_idx[6] = 3;
					inst[i].tied_op_idx_size = 7;
				}
				insns[i].detail = state & 2 ? &details[i] : NULL;
				inst[i].flat_insn = &insns[i];
			}
			MCInst_handleWriteback(&inst[0], RISCVDescs.Insts, count);
			RISCV_recordWriteback(&inst[1]);
			if (memcmp(inst[0].tied_op_idx, inst[1].tied_op_idx,
				   sizeof(inst[0].tied_op_idx)) ||
			    inst[0].tied_op_idx_size != inst[1].tied_op_idx_size ||
			    details[0].writeback != details[1].writeback) {
				fprintf(stderr, "RISC-V writeback mismatch %u state %u\n", opcode, state);
				return false;
			}
		}
	}
	return true;
}
#endif

#ifdef RISCV_USE_STACK_OPERAND_POSITIONS
static bool checkStackOperandPositions(void)
{
	size_t count = ARR_SIZE(RISCVDescs.Insts);
	for (unsigned opcode = 0; opcode < count; ++opcode) {
		const MCInstrDesc desc =
			MCInstrDesc_get(opcode, RISCVDescs.Insts, count);
		unsigned positions = 0;
		for (unsigned index = 0; index < desc.NumOperands; ++index) {
			if (desc.OpInfo[index].RegClass != RISCV_SPRegClassID)
				continue;
			if (index >= 8)
				return false;
			positions |= 1U << index;
		}
		if (positions != RISCV_getStackOperandPositions(opcode)) {
			fprintf(stderr, "RISC-V stack operand mismatch %u\n",
				opcode);
			return false;
		}
	}
	return true;
}
#endif

int main(void)
{
#ifdef WRITEBACK_TEST_ARM
	if (!check(ARMDescs.Insts, ARMWritebackFlags, ARR_SIZE(ARMDescs.Insts),
		   "ARM"))
		return 1;
#endif
#ifdef WRITEBACK_TEST_RISCV
#ifdef RISCV_USE_STACK_OPERAND_POSITIONS
	if (!checkStackOperandPositions())
		return 1;
#endif
	if (!checkRISCVWriteback())
		return 1;
#endif
	return 0;
}
