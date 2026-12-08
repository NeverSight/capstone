/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include <capstone/capstone.h>
#include <stdio.h>
#include <string.h>

struct move {
	uint8_t bytes[6], length, width;
	x86_insn id;
	bool store, wide_only;
};

static const struct move moves[] = {
	{ { 0x0f, 0x6e, 0x0b }, 3, 4, X86_INS_MOVD, false, false },
	{ { 0x0f, 0x7e, 0x0b }, 3, 4, X86_INS_MOVD, true, false },
	{ { 0x0f, 0x6f, 0x0b }, 3, 8, X86_INS_MOVQ, false, false },
	{ { 0x0f, 0x7f, 0x0b }, 3, 8, X86_INS_MOVQ, true, false },
	{ { 0x48, 0x0f, 0x6e, 0x0b }, 4, 8, X86_INS_MOVQ, false, true },
	{ { 0x48, 0x0f, 0x7e, 0x0b }, 4, 8, X86_INS_MOVQ, true, true },
	{ { 0x66, 0x0f, 0x6e, 0x0b }, 4, 4, X86_INS_MOVD, false, false },
	{ { 0x66, 0x0f, 0x7e, 0x0b }, 4, 4, X86_INS_MOVD, true, false },
	{ { 0x66, 0x48, 0x0f, 0x6e, 0x0b }, 5, 8, X86_INS_MOVQ, false, true },
	{ { 0x66, 0x48, 0x0f, 0x7e, 0x0b }, 5, 8, X86_INS_MOVQ, true, true },
	{ { 0xf3, 0x0f, 0x7e, 0x0b }, 4, 8, X86_INS_MOVQ, false, false },
	{ { 0x66, 0x0f, 0xd6, 0x0b }, 4, 8, X86_INS_MOVQ, true, false },
	{ { 0xc5, 0xf9, 0x6e, 0x0b }, 4, 4, X86_INS_VMOVD, false, false },
	{ { 0xc5, 0xf9, 0x7e, 0x0b }, 4, 4, X86_INS_VMOVD, true, false },
	{ { 0xc5, 0xfa, 0x7e, 0x0b }, 4, 8, X86_INS_VMOVQ, false, false },
	{ { 0xc5, 0xf9, 0xd6, 0x0b }, 4, 8, X86_INS_VMOVQ, true, false },
	{ { 0xc4, 0xe1, 0x79, 0x6e, 0x0b }, 5, 4, X86_INS_VMOVD, false, false },
	{ { 0xc4, 0xe1, 0x79, 0x7e, 0x0b }, 5, 4, X86_INS_VMOVD, true, false },
	{ { 0xc4, 0xe1, 0xf9, 0x6e, 0x0b }, 5, 8, X86_INS_VMOVQ, false, true },
	{ { 0xc4, 0xe1, 0xf9, 0x7e, 0x0b }, 5, 8, X86_INS_VMOVQ, true, true },
	{ { 0xc4, 0xe1, 0x7a, 0x7e, 0x0b }, 5, 8, X86_INS_VMOVQ, false, false },
	{ { 0xc4, 0xe1, 0x79, 0xd6, 0x0b }, 5, 8, X86_INS_VMOVQ, true, false },
	{ { 0x62, 0xf1, 0x7d, 0x08, 0x6e, 0x0b },
	  6,
	  4,
	  X86_INS_VMOVD,
	  false,
	  false },
	{ { 0x62, 0xf1, 0x7d, 0x08, 0x7e, 0x0b },
	  6,
	  4,
	  X86_INS_VMOVD,
	  true,
	  false },
	{ { 0x62, 0xf1, 0xfd, 0x08, 0x6e, 0x0b },
	  6,
	  8,
	  X86_INS_VMOVQ,
	  false,
	  true },
	{ { 0x62, 0xf1, 0xfd, 0x08, 0x7e, 0x0b },
	  6,
	  8,
	  X86_INS_VMOVQ,
	  true,
	  true },
	{ { 0x62, 0xf1, 0xfe, 0x08, 0x7e, 0x0b },
	  6,
	  8,
	  X86_INS_VMOVQ,
	  false,
	  false },
	{ { 0x62, 0xf1, 0xfd, 0x08, 0xd6, 0x0b },
	  6,
	  8,
	  X86_INS_VMOVQ,
	  true,
	  false },
};

static bool check_moves(csh handle, bool wide, bool att)
{
	for (size_t i = 0; i < sizeof(moves) / sizeof(moves[0]); ++i) {
		const struct move *move = &moves[i];
		if (move->wide_only && !wide)
			continue;
		cs_insn *insn;
		if (cs_disasm(handle, move->bytes, move->length, 0x1000, 1,
			      &insn) != 1)
			return false;
		const cs_x86 *x86 = &insn->detail->x86;
		const unsigned memory_index = att == move->store;
		const cs_x86_op *memory = &x86->operands[memory_index];
		const cs_x86_op *reg = &x86->operands[1 - memory_index];
		bool ok = insn->size == move->length && insn->id == move->id &&
			  x86->op_count == 2 && memory->type == X86_OP_MEM &&
			  memory->size == move->width &&
			  reg->type == X86_OP_REG &&
			  memory->access ==
				  (move->store ? CS_AC_WRITE : CS_AC_READ) &&
			  reg->access ==
				  (move->store ? CS_AC_READ : CS_AC_WRITE);
		if (!ok)
			fprintf(stderr, "%s %s (case %zu)\n", insn->mnemonic,
				insn->op_str, i);
		cs_free(insn, 1);
		if (!ok)
			return false;
	}
	return true;
}

static bool check_att_ymm_memory(csh handle)
{
	const uint8_t bytes[] = { 0xc5, 0xc5, 0xe5, 0x80, 0x84, 0x59, 0x11, 0 };
	const uint8_t *current = bytes;
	size_t size = sizeof(bytes);
	uint64_t address = 0x1000;
	cs_insn *insn = cs_malloc(handle);
	if (!insn)
		return false;

	bool ok = cs_disasm_iter(handle, &current, &size, &address, insn) &&
		  size == 0 && insn->id == X86_INS_VPMULHW &&
		  strcmp(insn->mnemonic, "vpmulhw") == 0 &&
		  strcmp(insn->op_str, "0x115984(%eax), %ymm7, %ymm0") == 0;
	if (ok) {
		const cs_x86 *x86 = &insn->detail->x86;
		const cs_x86_op *mem = &x86->operands[0];
		ok = x86->op_count == 3 && mem->type == X86_OP_MEM &&
		     mem->size == 32 && mem->access == CS_AC_READ &&
		     mem->mem.base == X86_REG_EAX && mem->mem.scale == 1 &&
		     mem->mem.disp == 0x115984 &&
		     x86->operands[1].type == X86_OP_REG &&
		     x86->operands[1].reg == X86_REG_YMM7 &&
		     x86->operands[1].size == 32 &&
		     x86->operands[1].access == CS_AC_READ &&
		     x86->operands[2].type == X86_OP_REG &&
		     x86->operands[2].reg == X86_REG_YMM0 &&
		     x86->operands[2].size == 32 &&
		     x86->operands[2].access == CS_AC_WRITE;
	}
	cs_free(insn, 1);
	return ok;
}

static bool check_scan(csh handle, bool wide)
{
	if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_OFF) != CS_ERR_OK ||
	    cs_option(handle, CS_OPT_TEXT, CS_OPT_OFF) != CS_ERR_OK)
		return false;
	cs_insn *insn = cs_malloc(handle);
	if (!insn)
		return false;
	bool ok = true;
	for (size_t i = 0; i < sizeof(moves) / sizeof(moves[0]); ++i) {
		const struct move *move = &moves[i];
		if (move->wide_only && !wide)
			continue;
		const uint8_t *code = move->bytes;
		size_t size = move->length;
		uint64_t address = 0x1000;
		if (!cs_disasm_iter(handle, &code, &size, &address, insn) ||
		    insn->id != move->id || insn->size != move->length ||
		    size != 0) {
			fprintf(stderr, "scan case %zu\n", i);
			ok = false;
			break;
		}
	}
	cs_free(insn, 1);
	return ok;
}

static bool check_extrq_selector(csh handle)
{
	uint8_t code[] = { 0x66, 0x0f, 0x78, 0xc0, 0x04, 0x02 };
	for (unsigned mr = 0xc0; mr <= 0xff; ++mr) {
		code[3] = (uint8_t)mr;
		cs_insn *insn;
		size_t count = cs_disasm(handle, code, sizeof(code), 0, 1, &insn);
		if (!count) {
			if (mr < 0xc8)
				return false;
			continue;
		}
		bool ok = mr < 0xc8 && insn->id == X86_INS_EXTRQ &&
			  insn->size == sizeof(code);
		cs_free(insn, count);
		if (!ok)
			return false;
	}
	return true;
}

static bool check_extract_stores(csh handle, bool wide, bool att)
{
	const struct {
		uint8_t code[6];
		x86_insn id;
		uint8_t size;
		bool wide_only;
	} cases[] = {
		{ { 0xc4, 0xe3, 0x7d, 0x39, 0x0b, 1 }, X86_INS_VEXTRACTI128, 16, false },
		{ { 0xc4, 0xe3, 0x7d, 0x19, 0x0b, 1 }, X86_INS_VEXTRACTF128, 16, false },
		{ { 0x66, 0x0f, 0x3a, 0x17, 0x0b, 1 }, X86_INS_EXTRACTPS, 4, false },
		{ { 0xc4, 0xe3, 0x79, 0x17, 0x0b, 1 }, X86_INS_VEXTRACTPS, 4, false },
		{ { 0x66, 0x0f, 0x3a, 0x14, 0x0b, 1 }, X86_INS_PEXTRB, 1, false },
		{ { 0x66, 0x0f, 0x3a, 0x15, 0x0b, 1 }, X86_INS_PEXTRW, 2, false },
		{ { 0x66, 0x0f, 0x3a, 0x16, 0x0b, 1 }, X86_INS_PEXTRD, 4, false },
		{ { 0x66, 0x48, 0x0f, 0x3a, 0x16, 0x0b }, X86_INS_PEXTRQ, 8, true },
		{ { 0xc4, 0xe3, 0x79, 0x14, 0x0b, 1 }, X86_INS_VPEXTRB, 1, false },
		{ { 0xc4, 0xe3, 0x79, 0x15, 0x0b, 1 }, X86_INS_VPEXTRW, 2, false },
		{ { 0xc4, 0xe3, 0x79, 0x16, 0x0b, 1 }, X86_INS_VPEXTRD, 4, false },
		{ { 0xc4, 0xe3, 0xf9, 0x16, 0x0b, 1 }, X86_INS_VPEXTRQ, 8, true },
	};
	for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
		if (cases[i].wide_only && !wide)
			continue;
		uint8_t code[7];
		memcpy(code, cases[i].code, sizeof(cases[i].code));
		const unsigned modrm = cases[i].id == X86_INS_PEXTRQ ? 5 : 4;
		const unsigned length = modrm + 2;
		code[modrm + 1] = 1;
		for (unsigned mem = 0; mem < 2; ++mem) {
			code[modrm] = mem ? 0x0b : 0xc8;
			cs_insn *insn;
			if (cs_disasm(handle, code, length, 0, 1, &insn) != 1)
				return false;
			const cs_x86 *x = &insn->detail->x86;
			const cs_x86_op *dst = &x->operands[att ? 2 : 0];
			const cs_x86_op *src = &x->operands[1];
			bool ok = insn->id == cases[i].id && x->op_count == 3 &&
				  dst->access == CS_AC_WRITE && src->type == X86_OP_REG &&
				  src->access == CS_AC_READ &&
				  (mem ? dst->type == X86_OP_MEM && dst->size == cases[i].size :
					 dst->type == X86_OP_REG);
			if (!ok)
				fprintf(stderr, "extract access: %s %s (destination access %u)\n",
					insn->mnemonic, insn->op_str, dst->access);
			cs_free(insn, 1);
			if (!ok)
				return false;
		}
	}
	return true;
}

static bool check_half_vector_memory(csh handle, bool att)
{
	const uint8_t prefixes[][5] = {
		{ 0x0f }, { 0x66, 0x0f },
		{ 0xc5, 0xf8 }, { 0xc5, 0xf9 },
		{ 0x62, 0xf1, 0x7c, 0x08 }, { 0x62, 0xf1, 0xfd, 0x08 },
	};
	const uint8_t lengths[] = { 1, 2, 2, 2, 4, 4 };
	const x86_insn ids[][4] = {
		{ X86_INS_MOVLPS, X86_INS_MOVLPD, X86_INS_MOVHPS, X86_INS_MOVHPD },
		{ X86_INS_VMOVLPS, X86_INS_VMOVLPD, X86_INS_VMOVHPS, X86_INS_VMOVHPD },
	};
	cs_insn *record = cs_malloc(handle);
	if (!record)
		return false;
	bool ok = true;
	for (unsigned prefix = 0; prefix < sizeof(lengths) && ok; ++prefix) {
		const bool vex = prefix >= 2;
		for (unsigned form = 0; form < 4 && ok; ++form) {
			const bool store = (form & 1) != 0;
			uint8_t code[8];
			const unsigned head = lengths[prefix];
			memcpy(code, prefixes[prefix], head);
			code[head] = 0x12 + (form & 2) * 2 + store;
			code[head + 1] = 0x0b;
			const unsigned operands = 2 + (vex && !store);
			const unsigned memory_index = att == store ? operands - 1 : 0;
			const unsigned dest_index = att ? operands - 1 : 0;
			const uint8_t *cursor = code;
			size_t size = head + 2;
			uint64_t address = 0x1000;
			ok = cs_disasm_iter(handle, &cursor, &size, &address,
					    record) && size == 0;
			if (ok) {
				const cs_x86 *x86 = &record->detail->x86;
				const cs_x86_op *mem = &x86->operands[memory_index];
				const unsigned id = ids[vex][(form & 2) | (prefix & 1)];
				ok = record->id == id && x86->op_count == operands &&
				     mem->type == X86_OP_MEM && mem->size == 8 &&
				     mem->access == (store ? CS_AC_WRITE : CS_AC_READ) &&
				     x86->operands[dest_index].access ==
					     (store || vex ? CS_AC_WRITE : CS_AC_READ_WRITE);
			}
			if (!ok)
				fprintf(stderr, "half-vector memory access: prefix %u form %u (%u operands)\n",
					prefix, form, record->detail->x86.op_count);
		}
	}
	cs_free(record, 1);
	return ok;
}

int main(void)
{
	const cs_mode modes[] = { CS_MODE_32, CS_MODE_64 };
	for (unsigned i = 0; i < 2; ++i) {
		csh handle;
		if (cs_open(CS_ARCH_X86, modes[i], &handle))
			return 1;
		bool ok = cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) ==
			  CS_ERR_OK;
		for (unsigned att = 0; att < 2 && ok; ++att) {
			cs_err err = cs_option(handle, CS_OPT_SYNTAX,
					       att ? CS_OPT_SYNTAX_ATT :
						     CS_OPT_SYNTAX_INTEL);
			if (att && err == CS_ERR_X86_ATT)
				continue;
			ok = err == CS_ERR_OK &&
			     check_moves(handle, i != 0, att != 0) &&
			     check_extract_stores(handle, i != 0, att != 0) &&
			     check_half_vector_memory(handle, att != 0);
			if (ok && att && i == 0)
				ok = check_att_ymm_memory(handle);
		}
		ok = ok && check_scan(handle, modes[i] == CS_MODE_64);
		if (modes[i] != CS_MODE_16)
			ok = ok && check_extrq_selector(handle);
		cs_close(&handle);
		if (!ok)
			return 1;
	}
	return 0;
}
