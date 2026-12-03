/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_RISCV_WRITEBACK_H
#define CS_RISCV_WRITEBACK_H

/* Included after the generated writeback table and LLVM descriptors. */
static inline void RISCV_recordWriteback(MCInst *mi)
{
#ifdef RISCV_PACKED_WRITEBACK
	unsigned pair = RISCVTiedOperands[MCInst_getOpcode(mi)];
	if (pair == 0)
		return;
	if (pair == UINT8_MAX) {
		MCInst_handleWriteback(mi, RISCVDescs.Insts,
				       ARR_SIZE(RISCVDescs.Insts));
		return;
	}
	MCInst_recordTiedOperand(mi, pair >> 4, pair & 15);
#else
	if (RISCVWritebackFlags[MCInst_getOpcode(mi)])
		MCInst_handleWriteback(mi, RISCVDescs.Insts,
				       ARR_SIZE(RISCVDescs.Insts));
#endif
}

#endif
