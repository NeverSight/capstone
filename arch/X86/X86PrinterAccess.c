/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include "../../utils.h"
#include "../../Mapping.h"
#include "X86BaseInfo.h"
#include "X86InstPrinter.h"
#include "X86InstPrinterCommon.h"

#define GET_REGINFO_ENUM
#include "X86GenRegisterInfo.inc"

struct X86OpcodeAccess {
	uint64_t flags;
	uint8_t access[CS_X86_MAXIMUM_OPERAND_SIZE];
	uint16_t mnemonic;
};

#define X86_ACCESS_DATA __attribute__((section(".cs_x86_operand_access_rodata")))
#define X86_ACCESS_ATT_REGISTER_FORMS
#include "X86GenOpcodeAccess.inc"
#undef X86_ACCESS_ATT_REGISTER_FORMS

CAPSTONE_INTERNAL const uint8_t *__real_X86_get_op_access(cs_struct *h,
							  unsigned int id,
							  uint64_t *eflags);

/* The static ELF link redirects the two printers' external calls here. */
CAPSTONE_INTERNAL __attribute__((section(".cs_x86_operand_access_text")))
const uint8_t *__wrap_X86_get_op_access(cs_struct *h, unsigned int id,
				       uint64_t *eflags)
{
	if (id >= ARR_SIZE(opcode_access_index))
		return __real_X86_get_op_access(h, id, eflags);
	unsigned index = opcode_access_index[id];
	if (!index)
		return NULL;
	const struct X86OpcodeAccess *row = &x86_access_rows[index];
	*eflags = row->flags;
	return row->access;
}

#define X86_ATT_FORM_DATA __attribute__((section(".cs_x86_att_forms_data")))
static const uint8_t att_register_numbers[] X86_ATT_FORM_DATA = {
	[X86_XMM0] = 1, [X86_XMM1] = 2, [X86_XMM2] = 3, [X86_XMM3] = 4,
	[X86_XMM4] = 5, [X86_XMM5] = 6, [X86_XMM6] = 7, [X86_XMM7] = 8,
	[X86_YMM0] = 9, [X86_YMM1] = 10, [X86_YMM2] = 11, [X86_YMM3] = 12,
	[X86_YMM4] = 13, [X86_YMM5] = 14, [X86_YMM6] = 15, [X86_YMM7] = 16,
	[X86_EAX] = 17, [X86_ECX] = 18, [X86_EDX] = 19, [X86_EBX] = 20,
	[X86_ESP] = 21, [X86_EBP] = 22, [X86_ESI] = 23, [X86_EDI] = 24,
};

struct X86ATTRegister {
	char text[8];
	uint16_t reg;
	uint8_t size;
	uint8_t length;
};
static const struct X86ATTRegister att_registers[] X86_ATT_FORM_DATA = {
	{ "%xmm0", X86_REG_XMM0, 16, 5 },
	{ "%xmm1", X86_REG_XMM1, 16, 5 },
	{ "%xmm2", X86_REG_XMM2, 16, 5 },
	{ "%xmm3", X86_REG_XMM3, 16, 5 },
	{ "%xmm4", X86_REG_XMM4, 16, 5 },
	{ "%xmm5", X86_REG_XMM5, 16, 5 },
	{ "%xmm6", X86_REG_XMM6, 16, 5 },
	{ "%xmm7", X86_REG_XMM7, 16, 5 },
	{ "%ymm0", X86_REG_YMM0, 32, 5 },
	{ "%ymm1", X86_REG_YMM1, 32, 5 },
	{ "%ymm2", X86_REG_YMM2, 32, 5 },
	{ "%ymm3", X86_REG_YMM3, 32, 5 },
	{ "%ymm4", X86_REG_YMM4, 32, 5 },
	{ "%ymm5", X86_REG_YMM5, 32, 5 },
	{ "%ymm6", X86_REG_YMM6, 32, 5 },
	{ "%ymm7", X86_REG_YMM7, 32, 5 },
	{ "%eax", X86_REG_EAX, 4, 4 },
	{ "%ecx", X86_REG_ECX, 4, 4 },
	{ "%edx", X86_REG_EDX, 4, 4 },
	{ "%ebx", X86_REG_EBX, 4, 4 },
	{ "%esp", X86_REG_ESP, 4, 4 },
	{ "%ebp", X86_REG_EBP, 4, 4 },
	{ "%esi", X86_REG_ESI, 4, 4 },
	{ "%edi", X86_REG_EDI, 4, 4 },
};
#undef X86_ATT_FORM_DATA
#undef X86_ACCESS_DATA

CAPSTONE_INTERNAL cs_err __real_X86_option(cs_struct *handle,
					   cs_opt_type type, size_t value);
/* Compact register numbers cover single-digit XMM and YMM and 32-bit GPRs. */
__attribute__((section(".cs_x86_att_forms_text")))
static inline unsigned register_number(const MCOperand *op)
{
	if (!MCOperand_isReg(op))
		return 32;
	const unsigned reg = MCOperand_getReg(op);
	return reg < ARR_SIZE(att_register_numbers) && att_register_numbers[reg] ?
		att_register_numbers[reg] - 1 : 32;
}

__attribute__((section(".cs_x86_att_forms_text")))
static inline char *write_register(char *out, unsigned number)
{
	const struct X86ATTRegister *reg = &att_registers[number];
	/* The private stream has room for the widest token. The next
	 * operand or the final terminator covers the unused bytes. */
	memcpy(out, reg->text, sizeof(reg->text));
	return out + reg->length;
}

__attribute__((section(".cs_x86_att_forms_text"), noinline))
static void print_att_vector_row(MCInst *mi, SStream *stream, void *info,
				 unsigned index)
{
	if (mi->assembly[0] ||
	    mi->xAcquireRelease || mi->x86Lock || mi->x86_prefix[0] ||
	    mi->x86_prefix[1] || mi->has_imm || mi->csh->doing_mem ||
	    stream->index || stream->is_closed || stream->markup_stream ||
	    stream->prefixed_by_markup || cs_vsnprintf != cs_default_vsnprintf)
		goto fallback;
	const struct X86OpcodeAccess *row = &x86_access_rows[index];
	const unsigned recipe = att_register_operands[index - X86_ATT_REGISTER_FIRST];
	const unsigned count = recipe >> 6;
	/* Selected actions refer only to these already decoded operands. */
	unsigned r0 = register_number(MCInst_getOperand(mi, recipe & 3));
	unsigned r1 = count > 1 ?
			    register_number(MCInst_getOperand(mi, (recipe >> 2) & 3)) : 0;
	unsigned r2 = count == 3 ?
			    register_number(MCInst_getOperand(mi, (recipe >> 4) & 3)) : 0;
	if ((r0 | r1 | r2) >= 32)
		goto fallback;
	if (detail_is_set(mi)) {
		cs_x86 *x86 = &mi->flat_insn->detail->x86;
		if (x86->op_count || (mi->flags & X86_IP_HAS_EVEX_OPMASK))
			goto fallback;
		x86->eflags = row->flags;
		/* The generator verifies one access entry per printed operand. */
		memcpy(x86->prefix, mi->x86_prefix, sizeof(x86->prefix));
		unsigned regs[] = { r0, r1, r2 };
		for (unsigned i = 0; i < count; ++i) {
			cs_x86_op *op = &x86->operands[i];
			const unsigned n = regs[i];
			const struct X86ATTRegister *reg = &att_registers[n];
			op->type = X86_OP_REG;
			op->reg = reg->reg;
			op->size = reg->size;
			const unsigned permission = row->access[count - 1 - i];
			op->access = permission == CS_AC_IGNORE ? 0 : permission;
		}
		x86->op_count = count;
	}

	/* The mnemonic includes its tab. A short copy is covered by even the
	 * single-register output. Only multi-register rows have longer names. */
	const char *mnemonic = att_register_mnemonics + (row->mnemonic >> 5);
	const unsigned length = row->mnemonic & 31;
	if (length <= 8)
		memcpy(stream->buffer, mnemonic, 8);
	else
		memcpy(stream->buffer, mnemonic, 16);
	char *out = write_register(stream->buffer + length, r0);
	if (count > 1) {
		memcpy(out, ", ", 2);
		out = write_register(out + 2, r1);
	}
	if (count == 3) {
		memcpy(out, ", ", 2);
		out = write_register(out + 2, r2);
	}
	*out = '\0';
	stream->index = out - stream->buffer;
	return;

fallback:
	X86_ATT_printInst(mi, stream, info);
}

/* Keep lookup misses out of the register writer and its stack frame. */
__attribute__((section(".cs_x86_att_forms_text")))
static void print_att32_vector(MCInst *mi, SStream *stream, void *info)
{
	const unsigned opcode = MCInst_getOpcode(mi);
	if (opcode < ARR_SIZE(opcode_access_index)) {
		const unsigned index = opcode_access_index[opcode];
		if (index >= X86_ATT_REGISTER_FIRST) {
			print_att_vector_row(mi, stream, info, index);
			return;
		}
	}
	__attribute__((musttail)) return X86_ATT_printInst(mi, stream, info);
}

/* Use the usual handler to validate the change and update all option state. */
CAPSTONE_INTERNAL __attribute__((section(".cs_x86_att_forms_text")))
cs_err __wrap_X86_option(cs_struct *handle, cs_opt_type type, size_t value)
{
	cs_err error = __real_X86_option(handle, type, value);
	if (error == CS_ERR_OK && (type == CS_OPT_SYNTAX || type == CS_OPT_MODE) &&
	    handle->syntax == CS_OPT_SYNTAX_ATT) {
		const cs_mode width = handle->mode & (CS_MODE_16 | CS_MODE_32 |
						      CS_MODE_64);
		handle->printer = width == CS_MODE_32 ? print_att32_vector :
						      X86_ATT_printInst;
	}
	return error;
}
