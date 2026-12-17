/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include "arch/X86/X86Disassembler.h"
#include "arch/X86/X86InstPrinter.h"
#include "cs_disasm_internal.h"
#include "arch/X86/X86InstPrinterCommon.h"
#include "utils.h"
#include "cs_priv.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

struct X86OpcodeAccess {
	uint64_t flags;
	uint8_t access[CS_X86_MAXIMUM_OPERAND_SIZE];
	uint16_t mnemonic;
};

#define X86_ACCESS_DATA
#define X86_ACCESS_ATT_REGISTER_FORMS
#include "arch/X86/X86GenOpcodeAccess.inc"
#define X86_VEX_RECORD_PUBLIC_SHIFT 8
#define X86_VEX_RECORD_RECIPE_SHIFT 20
#define X86_VEX_RECORD_AVX2 (UINT32_C(1) << 28)
#define X86_VEX_RECORD_NOVLX (UINT32_C(1) << 29)
#ifdef X86_VERIFY_ATT_REGISTER_RECORDS
#define X86_ATT_READ_DATA
#include "arch/X86/X86GenATT32VexRegister.inc"
#endif

static uint32_t project(csh ud, unsigned form, unsigned opcode, bool *error)
{
	cs_struct *const h = (cs_struct *)(uintptr_t)ud;
	const bool vex = form < 2;
	const unsigned first = vex ? 0xc5 : form == 2 ? 0x66 : 0xf3;
	unsigned first_index = 0, public_id = 0, count = 0, group = 0, no_vlx = 0;
	unsigned source[3] = { 7, 7, 7 };
	unsigned observations = 0;
	unsigned vvvv_mask = 0;
	for (unsigned v = 0; v < (vex ? 8 : 1); ++v) {
		const uint8_t payload = vex ? 0xc1 | ((~v & 7) << 3) | (form << 2) : 0x0f;
		for (unsigned reg = 0; reg < 8; ++reg) {
			for (unsigned rm = 0; rm < 8; ++rm) {
				const uint8_t bytes[] = { first, payload, opcode, 0xc0 | (reg << 3) | rm };
				cs_detail detail = { 0 };
				cs_insn insn = { 0 };
				MCInst internal;
				uint16_t length = 0;
				insn.detail = &detail;
				MCInst_Init(&internal, CS_ARCH_X86);
				internal.csh = h;
				internal.flat_insn = &insn;
				if (!h->disasm(ud, bytes, sizeof(bytes), &internal, &length, 0, h->getinsn_info))
					continue;
				const unsigned uid = internal.Opcode;
				if (uid >= sizeof(opcode_access_index))
					continue;
				const unsigned index = opcode_access_index[uid];
				if (index < X86_ATT_REGISTER_FIRST)
					continue;

				uint16_t rendered = 0;
				if (!cs_decode_full_insn(h, bytes, sizeof(bytes), &insn, &rendered, false) ||
				    length != sizeof(bytes) || rendered != length || insn.size != length)
					goto invalid;
				const cs_x86 *x86 = &detail.x86;
				const struct X86OpcodeAccess *permit = &x86_access_rows[index];
				const unsigned recipe = att_register_operands[index - X86_ATT_REGISTER_FIRST];
				const unsigned n = recipe >> 6;
				if (n < 2 || n != x86->op_count || n > 3 || insn.id >= 4096 ||
				    detail.regs_read_count || detail.regs_write_count ||
				    detail.groups_count == 0 || detail.groups_count > 2 ||
				    x86->encoding.modrm_offset != 3 || x86->encoding.imm_size ||
				    x86->encoding.disp_size || x86->rex || x86->modrm != bytes[3] ||
				    x86->addr_size != 4 || x86->eflags != permit->flags ||
				    x86->opcode[0] != (vex ? 0xc5 : 0x0f) ||
				    x86->opcode[1] != (vex ? bytes[1] : bytes[2]) ||
				    x86->prefix[0] || x86->prefix[1] || x86->prefix[3] ||
				    x86->prefix[2] != (form == 2 ? 0x66 : 0))
					goto invalid;
				const unsigned a = detail.groups[0];
				const bool nl = detail.groups_count == 2;
				if ((vex ? a != X86_GRP_AVX && a != X86_GRP_AVX2 : a != X86_GRP_SSE2) ||
				    (nl && detail.groups[1] != X86_GRP_NOVLX))
					goto invalid;
				if (!observations) {
					first_index = index;
					public_id = insn.id;
					count = n;
					group = a;
					no_vlx = nl;
				} else if (first_index != index || public_id != insn.id || count != n ||
					   group != a || no_vlx != nl) {
					goto invalid;
				}
				for (unsigned i = 0; i < n; ++i) {
					const cs_x86_op *operand = &x86->operands[i];
					const unsigned number = operand->reg -
						(form == 1 ? X86_REG_YMM0 : X86_REG_XMM0);
					const unsigned access = permit->access[n - 1 - i];
					if (operand->type != X86_OP_REG || number >= 8 ||
					    operand->size != (form == 1 ? 32 : 16) ||
					    operand->access != (access == CS_AC_IGNORE ? 0 : access))
						goto invalid;
					source[i] &= (number == reg) | ((number == v && vex) << 1) |
						     ((number == rm) << 2);
					if (!source[i])
						goto invalid;
				}
				++observations;
				vvvv_mask |= 1u << v;
			}
		}
	}
	if (!observations)
		return 0;
	if (observations != (vex && count == 3 ? 512u : 64u) ||
	    vvvv_mask != (vex && count == 3 ? 255u : 1u))
		goto invalid;
	unsigned recipe = count << 6;
	for (unsigned i = 0; i < count; ++i) {
		unsigned n;
		switch (source[i]) {
		case 1:
			n = 0;
			break;
		case 2:
			n = 1;
			break;
		case 4:
			n = 2;
			break;
		default:
			goto invalid;
		}
		recipe |= n << (2 * i);
	}
	/* Match the one-based output form used by memory plans. New access
	 * descriptors must not renumber independent register plans. */
	const unsigned form_id = first_index - X86_ATT_REGISTER_FIRST + 1;
	const uint32_t plan = form_id | (public_id << X86_VEX_RECORD_PUBLIC_SHIFT) |
			      (recipe << X86_VEX_RECORD_RECIPE_SHIFT) |
			      (group == X86_GRP_AVX2 ? X86_VEX_RECORD_AVX2 : 0) |
			      (no_vlx ? X86_VEX_RECORD_NOVLX : 0);
	return plan;

invalid:
	fprintf(stderr, "Unexpected canonical register form at %u:%02x after %u matches\n", form, opcode,
		observations);
	*error = true;
	return 0;
}


#ifdef X86_VERIFY_ATT_REGISTER_RECORDS
/* The generated memory rows share the main printer's formatting descriptors.
 * The registers above used the uncombined mnemonic pool. */
struct X86ATTOutputForm {
	uint16_t opcode, mnemonic;
	uint8_t layout, access;
};
#define X86_ATT_OUTPUT_DATA
#define X86_ATT_INDEX_DATA
#define X86_ATT_STRING_DATA
#define att_register_mnemonics att_memory_mnemonics
#include "arch/X86/X86GenATTResolvedOutput.inc"
#undef att_register_mnemonics
#define X86_ATT_MEMORY_PLANS
#include "arch/X86/X86GenATT32SimdMemory.inc"

/* Each mask names the raw forms tested here. A missing entry is an error
 * even though the general decoder could still render that encoding. */
static const uint8_t att_memory_domain[256] = {
	[0x6f] = 0x3f, [0x7f] = 0x3f, [0xd5] = 0x01, [0xe5] = 0x11,
	[0xeb] = 0x01, [0xf5] = 0x11, [0xfd] = 0x11, [0xfe] = 0x11,
};

static bool verify_memory_form(cs_struct *h, unsigned format, unsigned opcode,
			       uint32_t plan)
{
	const unsigned form = plan & 255;
	const unsigned recipe = (plan >> X86_VEX_RECORD_RECIPE_SHIFT) & 255;
	const unsigned count = recipe >> 6;
	if (form < X86_ATT_MEMORY_FIRST || form >= ARR_SIZE(att_output_forms) ||
	    count < 2 || count > 3)
		return false;
	const struct X86ATTOutputForm *row = &att_output_forms[form];
	if (((row->layout >> 2) & 3) != count ||
	    att_output_index[att_output_slot(row->opcode)] != form)
		return false;
	const char *mnemonic = att_memory_mnemonics + (row->mnemonic >> 5);
	const unsigned name_size = (row->mnemonic & 31) - 1;
	if (name_size > 15 || (row->mnemonic >> 5) + name_size >= ARR_SIZE(att_memory_mnemonics))
		return false;
	const bool vex = format >= 2;
	const bool wide = format >= 4;
	const unsigned first = vex ? 0xc5 : format == 0 ? 0x66 : 0xf3;
	const unsigned pp = 1 + (format & 1);
	const unsigned group = !vex ? X86_GRP_SSE2 :
		(plan & X86_VEX_RECORD_AVX2) ? X86_GRP_AVX2 : X86_GRP_AVX;
	const bool no_vlx = (plan & X86_VEX_RECORD_NOVLX) != 0;
	const unsigned vector = wide ? X86_REG_YMM0 : X86_REG_XMM0;
	const unsigned width = wide ? 32 : 16;
	for (unsigned reg = 0; reg < 8; ++reg) {
		for (unsigned vvvv = 0; vvvv < (count == 3 ? 8u : 1u); ++vvvv) {
			const unsigned payload = vex ? 0xc0 | ((~vvvv & 7) << 3) |
						       (wide ? 4 : 0) | pp : 0x0f;
			const uint8_t bytes[] = { first, payload, opcode, 0x43 | (reg << 3), 0xed };
			cs_detail detail = { 0 };
			cs_insn insn = { .detail = &detail };
			uint16_t length = 0;
			if (!cs_decode_full_insn(h, bytes, sizeof(bytes), &insn, &length, false))
				return false;
			const cs_x86 *x86 = &detail.x86;
			if (length != sizeof(bytes) || insn.size != length ||
			    insn.id != ((plan >> X86_VEX_RECORD_PUBLIC_SHIFT) & 4095) ||
			    memcmp(insn.mnemonic, mnemonic, name_size) || insn.mnemonic[name_size] ||
			    detail.regs_read_count || detail.regs_write_count ||
			    detail.groups_count != 1 + no_vlx || detail.groups[0] != group ||
			    (no_vlx && detail.groups[1] != X86_GRP_NOVLX) ||
			    x86->op_count != count || x86->eflags || x86->addr_size != 4 ||
			    x86->encoding.modrm_offset != 3 || x86->encoding.disp_offset != 4 ||
			    x86->encoding.disp_size != 1 || x86->disp != -19)
				return false;
			unsigned memories = 0;
			for (unsigned i = 0; i < count; ++i) {
				const cs_x86_op *operand = &x86->operands[i];
				const unsigned source = (recipe >> (2 * i)) & 3;
				if (operand->size != width || operand->access != ((row->access >> (2 * i)) & 3))
					return false;
				if (source == 2) {
					++memories;
					if (operand->type != X86_OP_MEM || operand->mem.base != X86_REG_EBX ||
					    operand->mem.segment || operand->mem.index ||
					    operand->mem.scale != 1 || operand->mem.disp != -19)
						return false;
				} else if (source > 1 || operand->type != X86_OP_REG ||
					   operand->reg != vector + (source == 1 ? vvvv : reg)) {
					return false;
				}
			}
			if (memories != 1)
				return false;
		}
	}
	return true;
}

static bool verify_memory_records(cs_struct *h)
{
	for (unsigned opcode = 0; opcode < 256; ++opcode) {
		const uint32_t word = att_memory_index[((opcode * 219) >> 6) & 7];
		for (unsigned format = 0; format < 6; ++format) {
			const unsigned index = (word & 255) == opcode ?
				(word >> (8 + 3 * format)) & 7 : 0;
			const bool expected = (att_memory_domain[opcode] >> format) & 1;
			const unsigned offset = index + (word >> 26);
			if ((index != 0) != expected ||
			    (index && (offset >= ARR_SIZE(att_memory_plan) ||
			     !verify_memory_form(h, format, opcode, att_memory_plan[offset])))) {
				fprintf(stderr, "Stale PE32 SIMD memory plan for %02x/%u\n",
					opcode, format);
				return false;
			}
		}
	}
	return true;
}
#endif

int main(void)
{
	csh ud;
	if (cs_open(CS_ARCH_X86, CS_MODE_32, &ud) ||
	    cs_option(ud, CS_OPT_SYNTAX, CS_OPT_SYNTAX_ATT) ||
	    cs_option(ud, CS_OPT_DETAIL, CS_OPT_ON))
		return 1;

	/* Use the generic decoder and canonical printer as the oracle.
	 * The tested implementation can be present in this executable. */
	cs_struct *const handle = (cs_struct *)(uintptr_t)ud;
	handle->printer = X86_ATT_printInst;
#ifndef X86_VERIFY_ATT_REGISTER_RECORDS
	uint32_t rows[256][4];
#endif
	bool error = false;
	unsigned unique = 1;
	for (unsigned opcode = 0; opcode < 256; ++opcode) {
		bool mapped = false;
		for (unsigned form = 0; form < 4; ++form) {
			const uint32_t row = project(ud, form, opcode, &error);
			if (error)
				return 2;
			mapped |= row != 0;
#ifdef X86_VERIFY_ATT_REGISTER_RECORDS
			if (att_simd_index[opcode] >= ARR_SIZE(att_simd_opcodes) ||
			    row != att_simd_opcodes[att_simd_index[opcode]][form]) {
				fprintf(stderr, "Stale PE32 AT&T SIMD register plan for %02x/%u\n",
					opcode, form);
				return 3;
			}
#else
			rows[opcode][form] = row;
#endif
		}
		unique += mapped;
	}

#ifndef X86_VERIFY_ATT_REGISTER_RECORDS
	puts("/* Generated by suite/synctools/x86_att_register_records.c. */");
	puts("static const uint8_t att_simd_index[256] X86_ATT_READ_DATA = {");
	unsigned index = 1;
	for (unsigned opcode = 0; opcode < 256; ++opcode)
		if (rows[opcode][0] || rows[opcode][1] || rows[opcode][2] || rows[opcode][3])
			printf("\t[0x%02x] = %u,\n", opcode, index++);
	puts("};\n");
	printf("static const uint32_t att_simd_opcodes[%u][4] X86_ATT_READ_DATA = {\n", unique);
	puts("\t{ 0 },");
	for (unsigned opcode = 0; opcode < 256; ++opcode) {
		if (!rows[opcode][0] && !rows[opcode][1] && !rows[opcode][2] && !rows[opcode][3])
			continue;
		puts("\t{");
		for (unsigned form = 0; form < 4; ++form)
			if (rows[opcode][form])
				printf("\t\t[%u] = UINT32_C(0x%08" PRIx32 "),\n", form, rows[opcode][form]);
		puts("\t},");
	}
	puts("};");
#else
	if (unique != ARR_SIZE(att_simd_opcodes))
		return 4;
	if (!verify_memory_records(handle))
		return 5;
#endif
	cs_close(&ud);
	return 0;
}
