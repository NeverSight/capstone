/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include <stdio.h>
#include <string.h>
#include "../../cs_priv.h"

/* An installed decoder callback can inspect the decoded MC operands. It
 * also gives these tests the ordinary table decoder as an independent path. */
static Disasm_t ordinary;
static unsigned operand_count;
static unsigned mapped;

static void count_mapping(cs_struct *handle, cs_insn *insn, unsigned opcode)
{
	(void)handle;
	(void)insn;
	(void)opcode;
	++mapped;
}

static bool inspect_operands(csh handle, const uint8_t *code, size_t length,
			     MCInst *inst, uint16_t *size, uint64_t address,
			     void *info)
{
	bool ok = ordinary(handle, code, length, inst, size, address, info);
	operand_count = MCInst_getNumOperands(inst);
	return ok;
}

static bool compare(csh handles[2], uint32_t word, bool big_endian,
		    size_t length, bool has_operands)
{
	uint8_t code[4];
	for (unsigned i = 0; i < 4; ++i)
		code[big_endian ? 3 - i : i] = (uint8_t)(word >> (8 * i));
	const uint8_t *cursor[2] = { code, code };
	size_t left[2] = { length, length };
	uint64_t pc[2] = { UINT64_MAX - 2, UINT64_MAX - 2 };
	cs_insn insn[2];
	cs_detail detail[2];
	bool ok[2];
	for (unsigned i = 0; i < 2; ++i) {
		memset(&insn[i], 0xa5, sizeof(insn[i]));
		memset(&detail[i], 0x5a, sizeof(detail[i]));
		insn[i].is_alias = insn[i].usesAliasDetails = insn[i].illegal =
			false;
		insn[i].detail = &detail[i];
		ok[i] = cs_disasm_iter(handles[i], &cursor[i], &left[i], &pc[i],
				       &insn[i]);
		if (insn[i].detail != &detail[i])
			return false;
		insn[i].detail = NULL;
	}
	if (ok[0] == ok[1] && left[0] == left[1] && pc[0] == pc[1] &&
	    cursor[0] == cursor[1] &&
	    cs_errno(handles[0]) == cs_errno(handles[1]) &&
	    !memcmp(&insn[0], &insn[1], sizeof(cs_insn)) &&
	    !memcmp(&detail[0], &detail[1], sizeof(cs_detail)) &&
	    (!has_operands || (ok[1] && operand_count > 0)))
		return true;
	fprintf(stderr,
		"AArch64 scan mismatch for %08x, length %zu, %s-endian\n",
		(unsigned)word, length, big_endian ? "big" : "little");
	return false;
}

static bool check_mode(cs_mode mode)
{
	static const uint32_t words[] = {
		/* B/BL, ADR/ADRP and 32/64-bit compare-and-branch. */
		0x17ffffff,
		0x94000001,
		0x70ffffe1,
		0x9000001f,
		0x34ffffe0,
		0x3500001f,
		0xb4000021,
		0xb5fffffe,
		/* TBZ/TBNZ: W/X, bits 0, 31, 32 and 63, Rt including ZR. */
		0x36000000,
		0x37fffffe,
		0xb604001f,
		0xb7ffffff,
		/* B.cond: both displacement signs and all condition bits set. */
		0x54000000,
		0x547fffee,
		0x54800001,
		0x54ffffef,
		/* Immediate arithmetic, both widths, with flags, SP/ZR and LSL. */
		0x117fffff,
		0x3100001f,
		0x51000000,
		0x717fffe0,
		0x9100001f,
		0xb17fffe0,
		0xd1000000,
		0xf17fffff,
		/* STR/LDR imm12, both register extremes. */
		0x390003ff,
		0x397fffff,
		0x793fffff,
		0x79400000,
		0xb93fffff,
		0xb94003ff,
		0xf9000000,
		0xf97fffff,
	};
	static const uint32_t others[] = {
		/* PRFM, LDRSW, SIMD and unscaled offsets must fall back. */
		0xf9800000,
		0xb9800000,
		0x3d400000,
		0xf8400000,
		/* BC.cond and adjacent non-B.cond encodings must fall back. */
		0x54000010,
		0x54ffffff,
		0x55000000,
		0x56000000,
		0xd4000001,
		/* Other decoder classes and an unallocated word. */
		0x12000001,
		0x11800000,
		0xd503201f,
		0xffffffff,
	};
	csh handles[2] = { 0 };
	bool success = false, big_endian = mode == CS_MODE_BIG_ENDIAN;
	for (unsigned i = 0; i < 2; ++i)
		if (cs_open(CS_ARCH_AARCH64, mode, &handles[i]))
			goto done;
	cs_struct *reference = (cs_struct *)(uintptr_t)handles[1];
	ordinary = reference->disasm;
	reference->disasm = inspect_operands;
	for (unsigned options = 0; options < 4; ++options) {
		for (unsigned i = 0; i < 2; ++i)
			if (cs_option(handles[i], CS_OPT_TEXT,
				      options & 1 ? CS_OPT_ON : CS_OPT_OFF) ||
			    cs_option(handles[i], CS_OPT_DETAIL,
				      options & 2 ? CS_OPT_ON : CS_OPT_OFF))
				goto done;
		/* Replace only the ID callback. The decoder and printer remain
		 * built in; a failed decode must not invoke the mapper. */
		cs_struct *reader = (cs_struct *)(uintptr_t)handles[0];
		GetID_t original_id = reader->insn_id;
		reader->insn_id = count_mapping;
		mapped = 0;
		if (!compare(handles, words[0], big_endian, 3, false) ||
		    mapped != 0 ||
		    !compare(handles, words[0], big_endian, 4, true) ||
		    mapped != 1)
			goto done;
		reader->insn_id = original_id;
		for (unsigned i = 0; i < sizeof(words) / sizeof(words[0]); ++i)
			for (size_t length = 0; length <= 4; ++length)
				if (!compare(handles, words[i], big_endian,
					     length, length == 4))
					goto done;
		for (unsigned i = 0; i < sizeof(others) / sizeof(others[0]);
		     ++i)
			if (!compare(handles, others[i], big_endian, 4, false))
				goto done;
	}
	success = true;
done:
	for (unsigned i = 0; i < 2; ++i)
		if (handles[i])
			cs_close(&handles[i]);
	return success;
}

int main(void)
{
	return check_mode(CS_MODE_LITTLE_ENDIAN) &&
			       check_mode(CS_MODE_BIG_ENDIAN) ?
		       0 :
		       1;
}
