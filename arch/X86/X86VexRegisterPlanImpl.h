/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

/* The VEX register plan supplies the public fields for vvvv register operands.
 * Memory forms and unsupported vector widths fall back before any output. */
static bool X86_VEX_REGISTER_PLAN(const uint8_t *code, size_t size,
				   cs_insn *insn, uint16_t *insn_size,
				   unsigned prefix)
{
	const unsigned flags = code[prefix - 1];
	const unsigned map = prefix == 2 ? 1 : code[1] & 31;
	if ((flags & 3) != 1 || !map || map > 3)
		return false;
	const unsigned ll = (flags >> 2) & 1;
	const unsigned w = prefix == 3 && (flags & 0x80);
	const unsigned rxb = (~(unsigned)code[1] >> 5) & (prefix == 2 ? 4 : 7);
	const unsigned modrm = code[prefix + 1];
	const unsigned opcode = code[prefix];
	if (map == 1 && opcode >= 0x71 && opcode <= 0x73) {
		unsigned index = vex_shift_plans[opcode - 0x71]
						[(modrm >> 3) & 7][w * 2 + ll];
		if (!index || size < prefix + 3)
			return false;
		const unsigned regs[] = { (~flags >> 3) & 15,
					  (modrm & 7) | ((rxb & 1) << 3) };
		return X86_WRITE_VEX_REGISTERS(code, insn, insn_size,
					    &vex_shift_rows[index], prefix, ll,
					    0x40 | (w << 3) | rxb, ll, regs, 2);
	}
	const unsigned plan = vex_register_plans[map - 1][code[prefix]];
	const unsigned index = vex_register_widths[plan][w * 2 + ll];
	if (!index)
		return false;
	const struct VectorOutputRow *row = &vex_register_rows[index];
	if (size < prefix + 2 + row->immediate)
		return false;
	const unsigned regs[] = { ((modrm >> 3) & 7) | ((rxb & 4) << 1),
				  (~flags >> 3) & 15,
				  (modrm & 7) | ((rxb & 1) << 3) };
	return X86_WRITE_VEX_REGISTERS(code, insn, insn_size, row, prefix, ll,
				    0x40 | (w << 3) | rxb, ll, regs, 3);
}
