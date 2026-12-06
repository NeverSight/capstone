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
	const uint32_t plan = first_index | (public_id << X86_VEX_RECORD_PUBLIC_SHIFT) |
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
#endif
	cs_close(&ud);
	return 0;
}
