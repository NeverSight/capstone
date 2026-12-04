/* Capstone Disassembly Engine, http://www.capstone-engine.org */
/* By Rot127 <unisono@quyllur.org> 2022-2023 */

#ifndef CS_PPC_INSTRINFO_H
#define CS_PPC_INSTRINFO_H

#include "PPCMCTargetDesc.h"

static bool isVFRegister(unsigned Reg)
{
	return Reg >= PPC_VF0 && Reg <= PPC_VF31;
}
static bool isVRRegister(unsigned Reg)
{
	return Reg >= PPC_V0 && Reg <= PPC_V31;
}

/// getRegNumForOperand - some operands use different numbering schemes
/// for the same registers. For example, a VSX instruction may have any of
/// vs0-vs63 allocated whereas an Altivec instruction could only have
/// vs32-vs63 allocated (numbered as v0-v31). This function returns the actual
/// register number needed for the opcode/operand number combination.
/// The operand number argument will be useful when we need to extend this
/// to instructions that use both Altivec and VSX numbering (for different
/// operands).
static unsigned PPCInstrInfo_getRegNumForOperand(const MCInst *MI,
						 unsigned Reg, unsigned OpNo)
{
	/* Other registers keep their numbering for every operand class. */
	const bool vf = isVFRegister(Reg);
	if (!vf && !isVRRegister(Reg))
		return Reg;
	const MCInstrDesc *Desc = MCInstrDesc_get(MCInst_getOpcode(MI),
						  PPCDescs.Insts,
						  ARR_SIZE(PPCDescs.Insts));
	const int16_t regClass = Desc->OpInfo[OpNo].RegClass;
	if (vf) {
		if (regClass == PPC_VSSRCRegClassID || regClass == PPC_VSFRCRegClassID)
			return PPC_VSX32 + (Reg - PPC_VF0);
	} else if (regClass == PPC_VSRCRegClassID) {
		return PPC_VSX32 + (Reg - PPC_V0);
	}
	return Reg;
}

#endif // CS_PPC_INSTRINFO_H
