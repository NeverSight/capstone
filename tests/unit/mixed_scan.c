/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include <stdio.h>
#include <string.h>
#include "../../cs_priv.h"

/* The forwarding callback forces ordinary operand construction. */
static Disasm_t ordinary;
static bool forward(csh handle, const uint8_t *code, size_t length, MCInst *mi,
		    uint16_t *size, uint64_t address, void *info)
{
	return ordinary(handle, code, length, mi, size, address, info);
}

static bool compare(csh handles[2], uint32_t word, size_t length)
{
	const uint8_t bytes[] = { (uint8_t)word, (uint8_t)(word >> 8),
				  (uint8_t)(word >> 16),
				  (uint8_t)(word >> 24) };
	const uint8_t *ptr[] = { bytes, bytes };
	uint64_t pc[] = { UINT64_MAX - 1, UINT64_MAX - 1 };
	size_t left[] = { length, length };
	cs_insn insn[2];
	cs_detail detail[2];
	bool ok[2];
	for (unsigned side = 0; side < 2; ++side) {
		memset(&insn[side], 0xa5, sizeof(cs_insn));
		memset(&detail[side], 0x5a, sizeof(cs_detail));
		insn[side].is_alias = insn[side].usesAliasDetails =
			insn[side].illegal = false;
		insn[side].detail = &detail[side];
		ok[side] = cs_disasm_iter(handles[side], &ptr[side],
					  &left[side], &pc[side], &insn[side]);
		if (insn[side].detail != &detail[side])
			return false;
		insn[side].detail = NULL;
	}
	if (ok[0] == ok[1] && left[0] == left[1] && ptr[0] == ptr[1] &&
	    pc[0] == pc[1] && cs_errno(handles[0]) == cs_errno(handles[1]) &&
	    !memcmp(insn, insn + 1, sizeof(cs_insn)) &&
	    !memcmp(detail, detail + 1, sizeof(cs_detail)))
		return true;
	fprintf(stderr, "Scan mismatch for %08x, length %zu\n", (unsigned)word,
		length);
	return false;
}

static bool check_mode(cs_arch arch, cs_mode mode)
{
	csh h[2] = { 0 };
	for (unsigned i = 0; i < 2; ++i) {
		if (cs_open(arch, mode, &h[i]) != CS_ERR_OK)
			return false;
		if (i) {
			cs_struct *s = (cs_struct *)(uintptr_t)h[i];
			ordinary = s->disasm;
			s->disasm = forward;
		}
		if (cs_option(h[i], CS_OPT_TEXT, CS_OPT_OFF) != CS_ERR_OK)
			return false;
	}
	bool valid = true;
	uint32_t sample;
	if (arch == CS_ARCH_AARCH64) {
		sample = 0x910003fd;
		for (unsigned top = 0; top < 256 && valid; ++top)
			for (unsigned n = 0; n < 256 && valid; ++n) {
				const uint32_t word =
					top << 24 |
					((n * UINT32_C(0x9e3779b9)) & 0xffffff);
				valid = compare(h, word, 4);
			}
		/* ORR and its MOV alias, the neighboring ORN encoding and
		 * every shift, including the reserved W-register amounts. */
		for (uint32_t sf = 0; sf < 2 && valid; ++sf) {
			for (unsigned shift = 0; shift < 8 && valid; ++shift)
				for (unsigned n = 0; n < 64 && valid; ++n) {
					const uint32_t word =
						sf << 31 | 0x2a000000 |
						shift << 21 | n << 10;
					valid = compare(h, word | 0x3e0, 4) &&
						compare(h, word | 0x1f001f, 4);
				}
			/* MOVZ: vary hw independently of the immediate. The
			 * two high halfwords are reserved in 32-bit forms. */
			for (unsigned hw = 0; hw < 4 && valid; ++hw) {
				const uint32_t word = sf << 31 | 0x52800000 |
						      hw << 21;
				valid = compare(h, word, 4) &&
					compare(h, word | 0x1fffff, 4);
			}
		}
	} else if (arch == CS_ARCH_RISCV) {
		sample = 0x00108093;
		for (unsigned n = 0; n < 65536 && valid; ++n)
			valid = compare(h, n, 2);
		for (unsigned n = 0; n < 65536 && valid; ++n)
			valid = compare(h, n * UINT32_C(0x9e3779b9) | 3, 4);
	} else if (arch == CS_ARCH_PPC) {
		sample = 0x3860ffff;
		for (unsigned major = 0; major < 64 && valid; ++major)
			for (unsigned low = 0; low < 4 && valid; ++low) {
				valid = compare(h, major << 26 | low, 4) &&
					compare(h,
						major << 26 | 0x03fffffc | low,
						4);
			}
		/* Sweep every register pair and DS selector at both signed
		 * displacement limits, including update and reserved forms. */
		for (unsigned major = 58; major <= 62 && valid; major += 4)
			for (unsigned pair = 0; pair < 1024 && valid; ++pair)
				for (unsigned xo = 0; xo < 4 && valid; ++xo) {
					const uint32_t word =
						major << 26 | pair << 16 | xo;
					valid = compare(h, word | 0x7ffc, 4) &&
						compare(h, word | 0x8000, 4);
				}
	} else if (mode & CS_MODE_THUMB) {
		sample = 0x2001;
		/* Predicate and flag updates must advance together, even on IT. */
		valid = compare(h, 0xbf0c, 2) && compare(h, sample, 2) &&
			compare(h, 0x3801, 2) &&
			/* Conditional branches inside IT must still soft-fail. */
			compare(h, 0xbf08, 2) && compare(h, 0xd000, 2) &&
			compare(h, 0xd000, 2);
		for (unsigned n = 0; n < 65536 && valid; ++n)
			valid = compare(h, n, 2);
	} else {
		sample = 0xe3a01000;
		/* Branch conditions and all immediate opcode/Rn/Rd/S choices. */
		for (unsigned cond = 0; cond < 16 && valid; ++cond) {
			valid = compare(h, cond << 28 | 0x0affffff, 4) &&
				compare(h, cond << 28 | 0x0b000000, 4);
			for (unsigned f = 0; f < 8192 && valid; ++f)
				valid = compare(h,
						cond << 28 | 0x02000000 |
							f << 12 | 0x5a5,
						4);
			/* Sweep U/B/W/L and both registers, including PC and
			 * writeback aliases, at both ends of the imm12 range. */
			for (unsigned f = 0; f < 4096 && valid; ++f) {
				const uint32_t word = cond << 28 | 0x05000000 |
						      f << 12;
				valid = compare(h, word, 4) &&
					compare(h, word | 0xfff, 4);
			}
		}
	}
	const size_t size =
		(arch == CS_ARCH_ARM && (mode & CS_MODE_THUMB)) ? 2 : 4;
	for (size_t n = 0; n < size && valid; ++n)
		valid = compare(h, sample, n);
	for (unsigned on = 0; on < 3 && valid; ++on) {
		for (unsigned i = 0; i < 2; ++i)
			valid &= cs_option(h[i], CS_OPT_DETAIL,
					   on == 1 ? CS_OPT_OFF : CS_OPT_ON) ==
				 CS_ERR_OK;
		valid &= compare(h, sample, size);
	}
	cs_close(&h[0]);
	cs_close(&h[1]);
	return valid;
}

int main(void)
{
	const bool ok =
#ifdef CAPSTONE_HAS_AARCH64
		check_mode(CS_ARCH_AARCH64, CS_MODE_ARM) &&
#endif
#ifdef CAPSTONE_HAS_RISCV
		check_mode(CS_ARCH_RISCV, CS_MODE_RISCV32 | CS_MODE_RISCV_C) &&
		check_mode(CS_ARCH_RISCV, CS_MODE_RISCV64 | CS_MODE_RISCV_C) &&
#endif
		check_mode(CS_ARCH_ARM, CS_MODE_ARM) &&
		check_mode(CS_ARCH_ARM, CS_MODE_V8) &&
		check_mode(CS_ARCH_ARM, CS_MODE_THUMB) &&
		check_mode(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_V8) &&
		check_mode(CS_ARCH_PPC, CS_MODE_64) &&
		check_mode(CS_ARCH_PPC, CS_MODE_64 | CS_MODE_BIG_ENDIAN);
	return ok ? 0 : 1;
}
