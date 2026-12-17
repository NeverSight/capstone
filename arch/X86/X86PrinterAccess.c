/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include "../../cs_disasm_internal.h"
#include "../../utils.h"
#include "../../Mapping.h"
#include "X86BaseInfo.h"
#include "X86InstPrinter.h"
#include "X86InstPrinterCommon.h"

#ifdef __x86_64__
#include <emmintrin.h>
#endif

#define GET_REGINFO_ENUM
#include "X86GenRegisterInfo.inc"

#define GET_INSTRINFO_ENUM
#include "X86GenInstrInfo.inc"

struct X86OpcodeAccess {
	uint8_t flags;
	uint8_t access[CS_X86_MAXIMUM_OPERAND_SIZE];
};

struct X86ATTOutputForm {
	uint16_t opcode;
	uint16_t mnemonic;
	uint8_t layout;
	uint8_t access;
};

#define X86_ACCESS_DATA __attribute__((section(".cs_x86_operand_access_rodata")))
#ifdef X86_ATT_PREORDERED_ACCESS
/* The canonical access record ends with a zero terminator. */
struct X86ATTAccess {
	uint8_t access[CS_X86_MAXIMUM_OPERAND_SIZE - 1];
	uint8_t flags;
};
#define X86_ATT_ORDER_ROW_DATA __attribute__((section(".cs_x86_att_access_order_rodata"), aligned(1)))
#endif
#define X86_ACCESS_ROW_DATA __attribute__((section(".cs_x86_att_record_data"), aligned(8)))
#include "X86GenPackedOpcodeAccess.inc"
#undef X86_ATT_ORDER_ROW_DATA
#undef X86_ACCESS_ROW_DATA
#define CAPSTONE_OPCODE_ACCESS_INDEX_ONLY
#include "X86GenOpcodeAccess.inc"
#undef CAPSTONE_OPCODE_ACCESS_INDEX_ONLY

/* The opcode index reserves zero for a miss. Only the AT&T table
 * needs a physical row for that case. */
static inline const struct X86OpcodeAccess *access_row(unsigned index)
{
	return &x86_access_rows[index - 1];
}

static inline uint64_t access_row_flags(const struct X86OpcodeAccess *row)
{
	const unsigned flags = row->flags;
	return __builtin_expect(flags != 0, 0) ? x86_access_flags[flags] : 0;
}

#define X86_ATT_OUTPUT_DATA __attribute__((section(".cs_x86_att_index_rodata"), aligned(2)))
#define X86_ATT_INDEX_DATA __attribute__((section(".cs_x86_att_before_riscv"), aligned(1)))
#define X86_ATT_STRING_DATA __attribute__((section(".cs_x86_att_before_riscv"), aligned(1)))
#include "X86GenATTResolvedOutput.inc"
#undef X86_ATT_STRING_DATA
#undef X86_ATT_INDEX_DATA
#undef X86_ATT_OUTPUT_DATA

CAPSTONE_INTERNAL const uint8_t *__real_X86_get_op_access(cs_struct *h,
							  unsigned int id,
							  uint64_t *eflags);

/* The static ELF link redirects the two printers' external calls here. */
CAPSTONE_INTERNAL __attribute__((section(".cs_x86_operand_access_text"), minsize))
const uint8_t *__wrap_X86_get_op_access(cs_struct *h, unsigned int id,
				       uint64_t *eflags)
{
	if (id >= ARR_SIZE(opcode_access_index))
		return __real_X86_get_op_access(h, id, eflags);
	unsigned index = opcode_access_index[id];
	if (!index)
		return NULL;
	const struct X86OpcodeAccess *row = access_row(index);
	*eflags = access_row_flags(row);
	return row->access;
}

#ifdef X86_ATT_PREORDERED_ACCESS
CAPSTONE_INTERNAL CS_PRESERVE_MOST void X86_getATTOperandAccessGeneric(cs_struct *h, unsigned int id, uint8_t *access, uint64_t *eflags);

/* Visit the same slot even while a custom formatter observes this record. */
CAPSTONE_INTERNAL __attribute__((nouwtable, section(".cs_x86_att_access_order_text")))
void CS_PRESERVE_MOST
X86_getATTOperandAccess(cs_struct *h, unsigned int id, uint8_t *access, uint64_t *eflags)
{
	if (id >= ARR_SIZE(opcode_access_index))
		__attribute__((musttail)) return X86_getATTOperandAccessGeneric(h, id, access, eflags);
	const unsigned index = opcode_access_index[id];
	const struct X86ATTAccess *row = &x86_att_access_order[index];
	if (index)
		*eflags = x86_access_flags[row->flags];
	memcpy(access, row->access, sizeof(row->access));
	access[sizeof(row->access)] = 0;
}
__asm__(".pushsection .cs_x86_att_access_order_text,\"ax\",@progbits\n"
        ".subsection 1\n"
        ".fill 17, 1, 0x90\n"
        ".popsection");
#endif

#define X86_ATT_FORM_DATA __attribute__((section(".cs_x86_att_index_rodata"), aligned(1)))
static const uint8_t att_gpr_numbers[] X86_ATT_FORM_DATA = {
	[X86_EAX - X86_EAX] = 17, [X86_ECX - X86_EAX] = 18,
	[X86_EDX - X86_EAX] = 19, [X86_EBX - X86_EAX] = 20,
	[X86_ESP - X86_EAX] = 21, [X86_EBP - X86_EAX] = 22,
	[X86_ESI - X86_EAX] = 23, [X86_EDI - X86_EAX] = 24,
};
typedef char X86ATTVectorsAreContiguous[(X86_XMM7 == X86_XMM0 + 7 &&
	X86_YMM0 == X86_XMM0 + 32 && X86_YMM7 == X86_YMM0 + 7) ? 1 : -1];

struct X86ATTRegister {
	char text[5];
	uint8_t reg;
	uint8_t size;
	uint8_t length;
};
typedef char X86ATTRegisterIdFits[(X86_REG_YMM7 <= UINT8_MAX && X86_REG_EDI <= UINT8_MAX) ? 1 : -1];
static const struct X86ATTRegister att_registers[]
	__attribute__((section(".cs_x86_att_index_rodata"), aligned(1))) = {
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
	const unsigned vector = reg - X86_XMM0;
	if ((vector & ~39u) == 0)
		return (vector & 7u) + ((vector >> 2) & 8u);
	const unsigned gpr = reg - X86_EAX;
	return gpr < ARR_SIZE(att_gpr_numbers) && att_gpr_numbers[gpr] ?
		att_gpr_numbers[gpr] - 1 : 32;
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

static inline __attribute__((always_inline)) char *write_att32_displacement(char *out, int32_t disp, bool absolute)
{
	uint32_t magnitude = (uint32_t)disp;
	if (!absolute && disp < 0) {
		*out++ = '-';
		magnitude = 0u - magnitude;
	}
	if (magnitude <= HEX_THRESHOLD) {
		*out++ = '0' + magnitude;
		return out;
	}
	*out++ = '0';
	*out++ = 'x';
	for (int shift = (31 - __builtin_clz(magnitude)) & ~3; shift >= 0; shift -= 4)
		*out++ = "0123456789abcdef"[(magnitude >> shift) & 15];
	return out;
}

static inline __attribute__((always_inline))
bool print_att32_memory(MCInst *mi, SStream *stream, const struct X86ATTOutputForm *form)
{
	if (mi->csh->imm_unsigned)
		return false;

	const unsigned address = form->layout & 3;
	const unsigned count = (form->layout >> 2) & 3;
	const unsigned width = 4u << ((form->layout >> 4) & 3);
	const bool store = (form->layout & 0x40) != 0;
	const MCOperand *base_op = MCInst_getOperand(mi, address + X86_AddrBaseReg);
	const unsigned index = MCOperand_getReg(MCInst_getOperand(mi, address + X86_AddrIndexReg));
	const unsigned segment = MCOperand_getReg(MCInst_getOperand(mi, address + X86_AddrSegmentReg));
	const MCOperand *disp_op = MCInst_getOperand(mi, address + X86_AddrDisp);
	if (segment || (index && index != X86_EIZ) || !MCOperand_isImm(disp_op))
		return false;
	const bool absolute = !MCOperand_getReg(base_op);
	const unsigned base = absolute ? 0 : register_number(base_op);
	if (absolute ? index != 0 : base < 16 || base >= 24)
		return false;
	const int64_t displacement = MCOperand_getImm(disp_op);
	if (displacement != (int32_t)displacement)
		return false;

	const unsigned dst = register_number(MCInst_getOperand(mi, store ? 5 : 0));
	const unsigned src = count == 3 ? register_number(MCInst_getOperand(mi, 1)) : 0;
	if ((dst | src) >= 24)
		return false;

	const unsigned memory = store ? 1 : 0;
	if (RECORD_HAS_DETAIL(mi->csh, mi->flat_insn)) {
		cs_x86 *x86 = &mi->flat_insn->detail->x86;
		if (x86->op_count || (mi->flags & X86_IP_HAS_EVEX_OPMASK))
			return false;
		x86->eflags = 0;
		memcpy(x86->prefix, mi->x86_prefix, sizeof(x86->prefix));
		for (unsigned i = 0; i < count; ++i) {
			cs_x86_op *operand = &x86->operands[i];
			operand->size = width;
			operand->access = (form->access >> (2 * i)) & 3;
			if (i == memory) {
				operand->type = X86_OP_MEM;
				operand->mem.base = absolute ? X86_REG_INVALID : att_registers[base].reg;
				operand->mem.segment = X86_REG_INVALID;
				operand->mem.index = X86_REG_INVALID;
				operand->mem.scale = 1;
				operand->mem.disp = displacement;
			} else {
				const unsigned reg = i == 1 && count == 3 ? src : dst;
				operand->type = X86_OP_REG;
				operand->reg = att_registers[reg].reg;
			}
		}
		x86->op_count = count;
	}

	char *out = stream->buffer;
	const char *mnemonic = att_register_mnemonics + (form->mnemonic >> 5);
	const unsigned length = form->mnemonic & 31;
	if (length <= 8)
		memcpy(out, mnemonic, 8);
	else
		memcpy(out, mnemonic, 16);
	out += length;
	for (unsigned i = 0; i < count; ++i) {
		if (i) {
			memcpy(out, ", ", 2);
			out += 2;
		}
		if (i != memory) {
			out = write_register(out, i == 1 && count == 3 ? src : dst);
			continue;
		}
		if (displacement || absolute)
			out = write_att32_displacement(out, (int32_t)displacement, absolute);
		if (!absolute) {
			*out++ = '(';
			out = write_register(out, base);
			*out++ = ')';
		}
	}
	*out = '\0';
	stream->index = out - stream->buffer;
	return true;
}


__attribute__((section(".cs_x86_att_forms_text"), noinline, minsize))
static void print_att_vector_row(MCInst *mi, SStream *stream, void *info,
				 const struct X86ATTOutputForm *form, bool memory)
{
	if (mi->assembly[0] ||
	    mi->xAcquireRelease || mi->x86Lock || mi->x86_prefix[0] ||
	    mi->x86_prefix[1] || mi->has_imm || mi->csh->doing_mem ||
	    stream->index || stream->is_closed || stream->markup_stream ||
	    stream->prefixed_by_markup || cs_vsnprintf != cs_default_vsnprintf)
		goto fallback;
	if (memory) {
		if (print_att32_memory(mi, stream, form))
			return;
		goto fallback;
	}
	const unsigned recipe = form->layout;
	const unsigned count = recipe >> 6;
	/* Selected actions refer only to these already decoded operands. */
	unsigned r0 = register_number(MCInst_getOperand(mi, recipe & 3));
	unsigned r1 = count > 1 ?
			    register_number(MCInst_getOperand(mi, (recipe >> 2) & 3)) : 0;
	unsigned r2 = count == 3 ?
			    register_number(MCInst_getOperand(mi, (recipe >> 4) & 3)) : 0;
	if ((r0 | r1 | r2) >= 32)
		goto fallback;
	if (RECORD_HAS_DETAIL(mi->csh, mi->flat_insn)) {
		cs_x86 *x86 = &mi->flat_insn->detail->x86;
		if (x86->op_count || (mi->flags & X86_IP_HAS_EVEX_OPMASK))
			goto fallback;
		const struct X86OpcodeAccess *row = access_row(form->access);
		x86->eflags = access_row_flags(row);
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
			op->access = row->access[count - 1 - i] & (CS_AC_READ | CS_AC_WRITE);
		}
		x86->op_count = count;
	}

	/* The mnemonic includes its tab. A short copy is covered by even the
	 * single-register output. Only multi-register rows have longer names. */
	const char *mnemonic = att_register_mnemonics + (form->mnemonic >> 5);
	const unsigned length = form->mnemonic & 31;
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
	const unsigned index = att_output_index[att_output_slot(opcode)];
	const struct X86ATTOutputForm *form = &att_output_forms[index];
	if (index && (form->opcode == opcode ||
	    (index < X86_ATT_MEMORY_FIRST && form->opcode + att_output_opcode_delta[index] == opcode))) {
		print_att_vector_row(mi, stream, info, form, index >= X86_ATT_MEMORY_FIRST);
		return;
	}
	__attribute__((musttail)) return X86_ATT_printInst(mi, stream, info);
}

#ifdef __x86_64__
CAPSTONE_INTERNAL void X86_printATT32Vector(MCInst *mi, SStream *stream, void *info)
	__attribute__((alias("print_att32_vector")));
#endif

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

#define X86_ATT_RECORD_CODE __attribute__((section(".cs_x86_att_record_text"), minsize))

/* Keep the small lookup beside the specialized code. This page is already
 * mapped, so the record reader leaves the end of the ELF image unchanged. */
#define X86_ATT_READ_DATA __attribute__((section(".cs_x86_att_before_riscv"), aligned(4)))
#define X86_VEX_RECORD_PUBLIC_SHIFT 8
#define X86_VEX_RECORD_RECIPE_SHIFT 20
#define X86_VEX_RECORD_AVX2 (UINT32_C(1) << 28)
#define X86_VEX_RECORD_NOVLX (UINT32_C(1) << 29)
#define X86_VEX_RECORD_READS_DST (UINT32_C(1) << 30)
typedef char X86VexRecordIdFits[(X86_INS_ENDING <= 4096) ? 1 : -1];
#include "X86GenATT32CompactRegister.inc"
#undef X86_ATT_READ_DATA

#define X86_ATT_READ_DATA __attribute__((section(".cs_x86_att_before_riscv"), aligned(8)))
#define X86_ATT_MEMORY_PLANS __attribute__((section(".cs_x86_att_before_riscv"), aligned(4)))
#include "X86GenATT32SimdMemory.inc"
#undef X86_ATT_MEMORY_PLANS
#undef X86_ATT_READ_DATA

#define X86_ATT_SHORT_DATA __attribute__((section(".cs_x86_att_before_riscv"), aligned(8)))
static const struct {
	uint16_t id;
	char mnemonic[6];
} att_short_record[] X86_ATT_SHORT_DATA = {
	{ X86_INS_PUSH, "pushl" },
	{ X86_INS_POP, "popl" },
	{ X86_INS_NOP, "nop" },
	{ X86_INS_INT3, "int3" },
};

static const struct {
	uint64_t flags;
	uint16_t reads[2], writes[3];
	uint8_t read_count, write_count, group;
} att_short_details[] X86_ATT_SHORT_DATA = {
	{ .reads = { X86_REG_ESP }, .writes = { X86_REG_ESP },
	  .read_count = 1, .write_count = 1, .group = X86_GRP_NOT64BITMODE },
	{ .flags = X86_EFLAGS_MODIFY_IF | X86_EFLAGS_MODIFY_NT |
		   X86_EFLAGS_RESET_TF | X86_EFLAGS_RESET_RF,
	  .reads = { X86_REG_EFLAGS, X86_REG_ESP },
	  .writes = { X86_REG_EFLAGS, X86_REG_EIP, X86_REG_ESP },
	  .read_count = 2, .write_count = 3, .group = X86_GRP_INT },
};

static X86_ATT_RECORD_CODE inline __attribute__((always_inline)) void
write_att32_short_record(cs_struct *handle, uint8_t opcode, cs_insn *insn,
			 uint16_t *length, unsigned kind)
{
	const bool stack = kind < 2;
	const struct X86ATTRegister *reg = &att_registers[16 + (opcode & 7)];
	insn->id = att_short_record[kind].id;
	*length = insn->size = 1;
	insn->bytes[0] = opcode;
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, att_short_record[kind].mnemonic, sizeof(att_short_record[kind].mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	if (stack)
		memcpy(insn->op_str, reg->text, sizeof(reg->text));
	if (!insn->detail)
		return;
	cs_detail *detail = insn->detail;
	memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
	if (!(handle->detail_opt & CS_OPT_ON))
		return;

	cs_x86 *x86 = &detail->x86;
	x86->addr_size = 4;
	x86->opcode[0] = opcode;
	if (kind == 2)
		return;
	const unsigned row = !stack;
	memcpy(detail->regs_read, att_short_details[row].reads, sizeof(att_short_details[row].reads));
	memcpy(detail->regs_write, att_short_details[row].writes, sizeof(att_short_details[row].writes));
	detail->regs_read_count = att_short_details[row].read_count;
	detail->regs_write_count = att_short_details[row].write_count;
	detail->groups[0] = att_short_details[row].group;
	detail->groups_count = 1;
	x86->eflags = att_short_details[row].flags;
	if (stack) {
		x86->op_count = 1;
		x86->operands[0].type = X86_OP_REG;
		x86->operands[0].reg = reg->reg;
		x86->operands[0].size = reg->size;
		x86->operands[0].access = kind == 0 ? CS_AC_READ : CS_AC_WRITE;
	}
}
#undef X86_ATT_SHORT_DATA

/* Register shifts share a destination recipe within each prefix family. */
static const struct {
	uint16_t sse, vex;
	char mnemonic[8];
} att_shift_plans[24] __attribute__((section(".cs_x86_att_shift_data"))) = {
	[2] = { X86_INS_PSRLW, X86_INS_VPSRLW, "vpsrlw" },
	[4] = { X86_INS_PSRAW, X86_INS_VPSRAW, "vpsraw" },
	[6] = { X86_INS_PSLLW, X86_INS_VPSLLW, "vpsllw" },
	[10] = { X86_INS_PSRLD, X86_INS_VPSRLD, "vpsrld" },
	[12] = { X86_INS_PSRAD, X86_INS_VPSRAD, "vpsrad" },
	[14] = { X86_INS_PSLLD, X86_INS_VPSLLD, "vpslld" },
	[18] = { X86_INS_PSRLQ, X86_INS_VPSRLQ, "vpsrlq" },
	[19] = { X86_INS_PSRLDQ, X86_INS_VPSRLDQ, "vpsrldq" },
	[22] = { X86_INS_PSLLQ, X86_INS_VPSLLQ, "vpsllq" },
	[23] = { X86_INS_PSLLDQ, X86_INS_VPSLLDQ, "vpslldq" },
};

CAPSTONE_INTERNAL CS_PRESERVE_MOST
__attribute__((section(".cs_x86_att_shift_text"), noinline, minsize))
bool X86_decodeATT32Shift(cs_struct *handle, const uint8_t *code, size_t size,
			 cs_insn *insn, uint16_t *length, cs_record_request request)
{
	if (size < 5 || handle->imm_unsigned)
		goto fallback;
	const bool vex = code[0] == 0xc5;
	const unsigned flags = code[1];
	if (vex ? (flags & 3) != 1 : code[0] != 0x66)
		goto fallback;
	const unsigned modrm = code[3];
	const unsigned index = (code[2] - 0x71) * 8 + ((modrm >> 3) & 7);
	const unsigned id = vex ? att_shift_plans[index].vex : att_shift_plans[index].sse;
	if (!id)
		goto fallback;

	const bool wide = vex && (flags & 4);
	const unsigned vector_base = wide ? 8 : 0;
	const unsigned rm = vector_base + (modrm & 7);
	const unsigned dst = vex ? vector_base + ((~flags >> 3) & 7) : rm;
	const unsigned immediate = code[4];
	insn->id = id;
	*length = insn->size = 5;
	memcpy(insn->bytes, code, 5);
	uint64_t mnemonic;
	memcpy(&mnemonic, att_shift_plans[index].mnemonic, sizeof(mnemonic));
	if (!vex)
		mnemonic >>= 8;
	memset(insn->mnemonic + sizeof(mnemonic), 0, sizeof(insn->mnemonic) - sizeof(mnemonic));
	memcpy(insn->mnemonic, &mnemonic, sizeof(mnemonic));

	memset(insn->op_str, 0, sizeof(insn->op_str));
	insn->op_str[0] = '$';
	char *out = write_att32_displacement(insn->op_str + 1, immediate, false);
	memcpy(out, ", ", 2);
	out = write_register(out + 2, rm);
	if (vex) {
		memcpy(out, ", ", 2);
		write_register(out + 2, dst);
	}

	if (insn->detail) {
		cs_detail *detail = insn->detail;
		memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		if (handle->detail_opt & CS_OPT_ON) {
			cs_x86 *x86 = &detail->x86;
			x86->prefix[2] = vex ? 0 : 0x66;
			x86->opcode[0] = vex ? 0xc5 : 0x0f;
			x86->opcode[1] = vex ? flags : code[2];
			x86->addr_size = 4;
			x86->modrm = modrm;
			x86->encoding.modrm_offset = 3;
			x86->encoding.imm_offset = 4;
			x86->encoding.imm_size = 1;
			x86->op_count = 2 + vex;
			x86->operands[0].type = X86_OP_IMM;
			x86->operands[0].imm = immediate;
			x86->operands[0].size = 1;
			x86->operands[1].type = X86_OP_REG;
			x86->operands[1].reg = att_registers[rm].reg;
			x86->operands[1].size = att_registers[rm].size;
			x86->operands[1].access = vex ? CS_AC_READ : CS_AC_READ | CS_AC_WRITE;
			if (vex) {
				x86->operands[2].type = X86_OP_REG;
				x86->operands[2].reg = att_registers[dst].reg;
				x86->operands[2].size = att_registers[dst].size;
				x86->operands[2].access = CS_AC_WRITE;
			}
			detail->groups[0] = !vex ? X86_GRP_SSE2 : wide ? X86_GRP_AVX2 : X86_GRP_AVX;
			detail->groups_count = 1;
		}
	}
	return true;

fallback: {
	__attribute__((musttail)) return cs_decode_full_insn(handle, code, size, insn, length, request);
}
}

#ifdef __x86_64__
static inline __attribute__((always_inline)) bool
writeATT32SimdRegisters(cs_struct *handle, cs_insn *insn,
			uint32_t header, uint32_t plan, unsigned count, unsigned vvvv)
{
	const unsigned first = header & 255;
	const unsigned flags = (header >> 8) & 255;
	const unsigned opcode = (header >> 16) & 255;
	const unsigned modrm = header >> 24;
	const bool vex = first == 0xc5, wide = vex && (flags & 4);
	const unsigned bank = wide ? 8 : 0;
	const struct X86ATTRegister *input = &att_registers[bank + (modrm & 7)];
	const struct X86ATTRegister *middle = &att_registers[bank + vvvv];
	const struct X86ATTRegister *destination = &att_registers[bank + ((modrm >> 3) & 7)];
	const bool three = count == 3;
	char *out = insn->op_str;
	/* The generated r/m, [vvvv], reg recipes use only five-byte names. */
	/* The third register overwrites the beginning of the zero tail. */
	memset(out + 12, 0, sizeof(insn->op_str) - 12);
	memcpy(out, input->text, sizeof(input->text));
	memcpy(out + 5, ", ", 2);
	out += 7;
	if (three) {
		memcpy(out, middle->text, sizeof(middle->text));
		memcpy(out + 5, ", ", 2);
		out += 7;
	}
	memcpy(out, destination->text, sizeof(destination->text));
	if (!insn->detail)
		return true;
	cs_detail *detail = insn->detail;
	memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
	if (!(handle->detail_opt & CS_OPT_ON))
		return true;
	cs_x86 *x86 = &detail->x86;
	x86->prefix[2] = first == 0x66 ? 0x66 : 0;
	x86->opcode[0] = vex ? 0xc5 : 0x0f;
	x86->opcode[1] = vex ? flags : opcode;
	x86->addr_size = 4;
	x86->modrm = modrm;
	x86->encoding.modrm_offset = 3;
	x86->op_count = count;
	detail->groups[0] = !vex ? X86_GRP_SSE2 :
		wide && (plan & X86_VEX_RECORD_AVX2) ? X86_GRP_AVX2 : X86_GRP_AVX;
	const bool no_vlx = (plan & X86_VEX_RECORD_NOVLX) != 0;
	if (no_vlx)
		detail->groups[1] = X86_GRP_NOVLX;
	detail->groups_count = 1 + no_vlx;
	cs_x86_op *op = x86->operands;
	op->type = X86_OP_REG;
	op->reg = input->reg;
	op->size = input->size;
	op->access = CS_AC_READ;
	op++;
	if (three) {
		op->type = X86_OP_REG;
		op->reg = middle->reg;
		op->size = middle->size;
		op->access = CS_AC_READ;
		op++;
	}
	op->type = X86_OP_REG;
	op->reg = destination->reg;
	op->size = destination->size;
	op->access = !three && (plan & X86_VEX_RECORD_READS_DST) ? CS_AC_READ_WRITE : CS_AC_WRITE;
	return true;
}
#endif

#ifdef __x86_64__
#include "X86VzeroOutput.h"

/* VZERO has no ModR/M, so the ordinary record has already declined it.
 * Keep the checks for this three-byte encoding off both SIMD hot paths. */
static CS_PRESERVE_MOST __attribute__((noinline, section(".cs_x86_att32_vzero_text")))
bool decodeATT32VzeroMiss(cs_struct *handle, const uint8_t *code, size_t size,
			cs_insn *insn, uint16_t *length, cs_record_request request)
{
	if (size >= 3 && code && code[0] == 0xc5 && code[2] == 0x77 &&
	    (code[1] & 0xfb) == 0xf8 &&
	    !request && !handle->no_text && handle->mode == CS_MODE_32 &&
	    !handle->mnem_list && !handle->doing_mem &&
	    handle->disasm == X86_getInstruction && handle->insn_id == X86_get_insn_id &&
	    handle->post_printer == X86_postprinter && cs_vsnprintf == cs_default_vsnprintf &&
	    (handle->printer == X86_printATT32Vector || handle->printer == X86_ATT_printInst) &&
	    (!insn->detail || (handle->detail_opt & CS_OPT_ON))) {
		X86_writeVzeroRecord(handle, code, insn, length, false);
		return true;
	}
	__attribute__((musttail)) return cs_decode_full_insn(
		handle, code, size, insn, length, request);
}
#endif

#ifdef __x86_64__
static bool writeATT32Vex2Codec(cs_struct *handle, const uint8_t *code,
			      size_t size, cs_insn *insn, uint16_t *length);
static bool writeATT32VmovdOrCodec(cs_struct *handle, const uint8_t *code,
				   size_t size, cs_insn *insn, uint16_t *length);
static bool X86_writeATT32Legacy(const uint8_t *code, size_t size, cs_insn *insn,
				 uint16_t *length);

#pragma clang section rodata = ".cs_x86_att32_indexed_rodata"
#define X86_ATT32_INDEXED 1
#define X86_ATT32_RECORD_STORAGE static __attribute__((section(".cs_x86_att32_indexed_text"), noinline, minsize))
#define X86_ATT32_RECORD decodeATT32IndexedRecord
#include "X86ATT32Record.h"
#undef X86_ATT32_RECORD
#undef X86_ATT32_RECORD_STORAGE
#undef X86_ATT32_INDEXED
#pragma clang section rodata = ""
#endif

#ifdef __x86_64__
static const uint8_t att32_mnemonic_mask[32]
	__attribute__((section(".cs_x86_att_record_mask_rodata"), aligned(1))) = {
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
};
#endif

#ifdef __x86_64__
/* The mixed image keeps the surrounding backend entries at these offsets. */
__asm__(".pushsection .cs_x86_att_record_text,\"ax\",@progbits\n"
	".subsection 1\n"
	".fill 50, 1, 0x90\n"
	".popsection");
#endif

#define X86_ATT32_INDEXED 0
#define X86_ATT32_RECORD_STORAGE CAPSTONE_INTERNAL X86_ATT_RECORD_CODE
#define X86_ATT32_RECORD X86_decodeATT32Record
#include "X86ATT32Record.h"
#undef X86_ATT32_RECORD
#undef X86_ATT32_RECORD_STORAGE
#undef X86_ATT32_INDEXED

static __attribute__((section(".cs_x86_att_move_text"), minsize)) inline char *
write_att32_base(char *out, unsigned base, int32_t displacement)
{
	const bool absolute = base >= 8;
	if (displacement || absolute)
		out = write_att32_displacement(out, displacement, absolute);
	if (!absolute) {
		*out++ = '(';
		out = write_register(out, 16 + base);
		*out++ = ')';
	}
	return out;
}

CAPSTONE_INTERNAL __attribute__((section(".cs_x86_att_move_text"), minsize)) CS_PRESERVE_MOST bool
X86_decodeATT32Move(cs_struct *handle, const uint8_t *code, size_t size,
		       cs_insn *insn, uint16_t *length, cs_record_request request)
{
	if (!code || size < 2 || request || handle->no_text || handle->mode != CS_MODE_32 ||
	    handle->imm_unsigned || handle->mnem_list || handle->doing_mem ||
	    handle->disasm != X86_getInstruction || handle->insn_id != X86_get_insn_id || handle->post_printer != X86_postprinter ||
	    cs_vsnprintf != cs_default_vsnprintf)
		goto fallback;
	const unsigned byte = code[0], modrm = code[1];
	const bool load = (byte & 2) != 0;
	const unsigned mod = modrm >> 6;
	const unsigned number = (modrm >> 3) & 7;
	const unsigned rm = modrm & 7;
	const bool memory = mod != 3;
	unsigned base = rm;
	unsigned sib = 0;
	unsigned disp_offset = 2;
	unsigned disp_size = 0;
	int32_t disp = 0;
	if (memory) {
		if (rm == 4) {
			if (size < 3)
				goto fallback;
			sib = code[2];
			if ((sib & 0x38) != 0x20)
				goto fallback;
			disp_offset = 3;
			base = sib & 7;
			if (mod == 0 && base == 5)
				goto fallback;
		}
		if (mod == 0 && rm == 5) {
			base = 8;
			disp_size = 4;
		} else {
			disp_size = mod == 2 ? 4 : mod;
		}
		if (size < disp_offset + disp_size)
			goto fallback;
		if (disp_size == 1)
			disp = (int8_t)code[disp_offset];
		else if (disp_size == 4)
			memcpy(&disp, code + disp_offset, sizeof(disp));
	}

	insn->id = X86_INS_MOV;
	*length = insn->size = disp_offset + disp_size;
	memcpy(insn->bytes, code, *length);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, "movl", 4);
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	if (load)
		out = memory ? write_att32_base(out, base, disp) :
			       write_register(out, rm + 16);
	else
		out = write_register(out, number + 16);
	memcpy(out, ", ", 2);
	out += 2;
	if (load)
		write_register(out, number + 16);
	else if (memory)
		write_att32_base(out, base, disp);
	else
		write_register(out, rm + 16);

	if (insn->detail) {
		memset(insn->detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		if (handle->detail_opt & CS_OPT_ON) {
			cs_x86 *x86 = &insn->detail->x86;
			x86->opcode[0] = byte;
			x86->addr_size = 4;
			x86->modrm = modrm;
			x86->encoding.modrm_offset = 1;
			x86->op_count = 2;
			cs_x86_op *r = &x86->operands[load];
			r->type = X86_OP_REG;
			r->reg = att_registers[16 + number].reg;
			r->size = 4;
			r->access = load ? CS_AC_WRITE : CS_AC_READ;
			cs_x86_op *other = &x86->operands[!load];
			other->size = 4;
			other->access = load ? CS_AC_READ : CS_AC_WRITE;
			if (memory) {
				x86->disp = disp;
				if (disp_size) {
					x86->encoding.disp_offset = disp_offset;
					x86->encoding.disp_size = disp_size;
				}
				if (sib) {
					x86->sib = sib;
					x86->sib_base = att_registers[16 + base].reg;
					x86->sib_scale = 1u << (sib >> 6);
				}
				other->type = X86_OP_MEM;
				other->mem.base = base < 8 ? att_registers[16 + base].reg : X86_REG_INVALID;
				other->mem.scale = 1;
				other->mem.disp = disp;
			} else {
				other->type = X86_OP_REG;
				other->reg = att_registers[16 + rm].reg;
			}
		}
	}
	return true;

fallback: {
	__attribute__((musttail)) return cs_decode_full_insn(handle, code, size, insn,
								   length, request);
}
}

/* Register-direct group one ALU and TEST share the same operand layout. */
static const struct X86ATTAluPlan {
	uint16_t id, opcode;
	char mnemonic[4];
} att_alu_plans[] __attribute__((section(".cs_x86_att_alu_data"))) = {
	{ X86_INS_ADD, X86_ADD32ri8, "addl" },
	{ X86_INS_OR,  X86_OR32ri8,  "orl"  },
	{ X86_INS_ADC, X86_ADC32ri8, "adcl" },
	{ X86_INS_SBB, X86_SBB32ri8, "sbbl" },
	{ X86_INS_AND, X86_AND32ri8, "andl" },
	{ X86_INS_SUB, X86_SUB32ri8, "subl" },
	{ X86_INS_XOR, X86_XOR32ri8, "xorl" },
	{ X86_INS_CMP, X86_CMP32ri8, "cmpl" },
	{ X86_INS_TEST, X86_TEST32rr, "test" },
};

CAPSTONE_INTERNAL CS_PRESERVE_MOST
__attribute__((section(".cs_x86_att_alu_text"), noinline, minsize))
bool X86_decodeATT32Alu(cs_struct *handle, const uint8_t *code, size_t size,
			  cs_insn *insn, uint16_t *length, cs_record_request request)
{
	if (!code || size < 2 || request || handle->no_text ||
	    handle->mode != CS_MODE_32 || handle->imm_unsigned ||
	    handle->mnem_list || handle->doing_mem || handle->disasm != X86_getInstruction ||
	    handle->insn_id != X86_get_insn_id || handle->post_printer != X86_postprinter ||
	    cs_vsnprintf != cs_default_vsnprintf)
		goto fallback;

	const unsigned lead = code[0], modrm = code[1];
	const bool test = lead == 0x85;
	if (modrm < 0xc0 || (!test && size < 3))
		goto fallback;
	const unsigned ext = (modrm >> 3) & 7;
	const unsigned rm = modrm & 7;
	const struct X86ATTAluPlan *plan = &att_alu_plans[test ? 8 : ext];
	const bool logical = ext == 1 || ext == 4 || ext == 6;
	const int32_t immediate = test ? 0 : (int8_t)code[2];

	insn->id = plan->id;
	*length = insn->size = test ? 2 : 3;
	memcpy(insn->bytes, code, 2);
	if (!test)
		insn->bytes[2] = code[2];
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, plan->mnemonic, sizeof(plan->mnemonic));
	if (test)
		insn->mnemonic[4] = 'l';

	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	if (test) {
		out = write_register(out, 16 + ext);
	} else {
		*out++ = '$';
		out = write_att32_displacement(out, immediate, logical);
	}
	memcpy(out, ", ", 2);
	write_register(out + 2, 16 + rm);

	if (insn->detail) {
		cs_detail *detail = insn->detail;
		memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		if (handle->detail_opt & CS_OPT_ON) {
			cs_x86 *x86 = &detail->x86;
			const struct X86OpcodeAccess *row =
				access_row(opcode_access_index[plan->opcode]);
			x86->eflags = access_row_flags(row);
			x86->addr_size = 4;
			x86->opcode[0] = lead;
			x86->modrm = modrm;
			x86->encoding.modrm_offset = 1;
			x86->op_count = 2;
			detail->regs_write[0] = X86_REG_EFLAGS;
			detail->regs_write_count = 1;
			if (!test && (ext == 2 || ext == 3)) {
				detail->regs_read[0] = X86_REG_EFLAGS;
				detail->regs_read_count = 1;
			}
			cs_x86_op *first = &x86->operands[0];
			first->size = 4;
			if (test) {
				first->type = X86_OP_REG;
				first->reg = att_registers[16 + ext].reg;
				first->access = row->access[1] & CS_AC_READ;
			} else {
				first->type = X86_OP_IMM;
				first->imm = logical ? (int64_t)(uint32_t)immediate : immediate;
				x86->encoding.imm_offset = 2;
				x86->encoding.imm_size = 1;
			}
			cs_x86_op *dst = &x86->operands[1];
			dst->size = 4;
			dst->type = X86_OP_REG;
			dst->reg = att_registers[16 + rm].reg;
			dst->access = row->access[0] & (CS_AC_READ | CS_AC_WRITE);
		}
	}
	return true;

fallback: {
	__attribute__((musttail)) return cs_decode_full_insn(handle, code, size, insn,
							   length, request);
}
}

#ifdef __x86_64__
static const struct X86ATTRegister att32_byte_registers[]
	__attribute__((section(".cs_x86_att32_lea_rodata"), aligned(1))) = {
	{ "%al", X86_REG_AL, 1, 3 }, { "%cl", X86_REG_CL, 1, 3 },
	{ "%dl", X86_REG_DL, 1, 3 }, { "%bl", X86_REG_BL, 1, 3 },
	{ "%ah", X86_REG_AH, 1, 3 }, { "%ch", X86_REG_CH, 1, 3 },
	{ "%dh", X86_REG_DH, 1, 3 }, { "%bh", X86_REG_BH, 1, 3 },
};

__attribute__((section(".cs_x86_att32_lea_text"), noinline))
static CS_PRESERVE_MOST bool X86_decodeATT32AddressScalar(cs_struct *handle, const uint8_t *code,
					      size_t size, cs_insn *insn, uint16_t *length,
					      cs_record_request request)
{
	if (size < 2 || request || handle->no_text || handle->mode != CS_MODE_32 ||
	    handle->imm_unsigned || handle->mnem_list || handle->doing_mem ||
	    handle->disasm != X86_getInstruction || handle->insn_id != X86_get_insn_id ||
	    handle->post_printer != X86_postprinter || cs_vsnprintf != cs_default_vsnprintf)
		goto fallback;
	const unsigned modrm = code[1], mod = modrm >> 6, rm = modrm & 7;
	const bool sib = rm == 4;
	const unsigned offset = 2 + sib;
	if (mod == 3 || size < offset)
		goto fallback;
	const unsigned addr = sib ? code[2] : 0;
	const unsigned base = sib ? addr & 7 : rm, index = sib ? (addr >> 3) & 7 : 4;
	const unsigned scale = addr >> 6;
	const bool no_base = !mod && base == 5;
	const bool absolute = no_base && !sib;
	const unsigned width = mod == 2 || no_base ? 4 : mod;
	const unsigned extent = offset + width;
	if (size < extent)
		goto fallback;
	int32_t disp = 0;
	if (width == 4)
		memcpy(&disp, code + offset, sizeof(disp));
	else if (width == 1)
		disp = (int8_t)code[offset];
	const unsigned opcode = code[0], number = (modrm >> 3) & 7;
	const bool lea = opcode == 0x8d;
	const bool load = lea || (opcode & 2);
	const struct X86ATTRegister *reg = lea ? &att_registers[16 + number] :
					        &att32_byte_registers[number];

	insn->id = lea ? X86_INS_LEA : X86_INS_MOV;
	insn->size = *length = (uint16_t)extent;
	memcpy(insn->bytes, code, extent);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, lea ? "leal" : "movb", 4);
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	if (!load) {
		memcpy(out, reg->text, sizeof(reg->text));
		out += reg->length;
		memcpy(out, ", ", 2);
		out += 2;
	}
	if (disp || absolute)
		out = write_att32_displacement(out, disp, absolute);
	if (!absolute) {
		*out++ = '(';
		if (!no_base)
			out = write_register(out, 16 + base);
		if (index != 4) {
			memcpy(out, ", ", 2);
			out = write_register(out + 2, 16 + index);
			if (scale) {
				memcpy(out, ", ", 2);
				out[2] = '0' + (1u << scale);
				out += 3;
			}
		}
		*out++ = ')';
	}
	if (load) {
		memcpy(out, ", ", 2);
		memcpy(out + 2, reg->text, sizeof(reg->text));
	}

	if (insn->detail) {
		cs_detail *detail = insn->detail;
		memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		if (!(handle->detail_opt & CS_OPT_ON))
			return true;
		if (lea) {
			detail->groups_count = 1;
			detail->groups[0] = X86_GRP_NOT64BITMODE;
		}
		cs_x86 *x86 = &detail->x86;
		x86->opcode[0] = opcode;
		x86->modrm = modrm;
		x86->addr_size = 4;
		x86->disp = disp;
		x86->encoding.modrm_offset = 1;
		if (width) {
			x86->encoding.disp_offset = offset;
			x86->encoding.disp_size = width;
		}
		x86->op_count = 2;
		cs_x86_op *mem = &x86->operands[!load];
		cs_x86_op *gpr = &x86->operands[load];
		mem->type = X86_OP_MEM;
		mem->size = reg->size;
		mem->access = load ? CS_AC_READ : CS_AC_WRITE;
		mem->mem.base = no_base ? X86_REG_INVALID : att_registers[16 + base].reg;
		mem->mem.index = index == 4 ? X86_REG_INVALID : att_registers[16 + index].reg;
		mem->mem.scale = index == 4 ? 1 : 1u << scale;
		mem->mem.disp = disp;
		gpr->type = X86_OP_REG;
		gpr->size = reg->size;
		gpr->access = load ? CS_AC_WRITE : CS_AC_READ;
		gpr->reg = reg->reg;
		if (sib) {
			x86->sib = addr;
			x86->sib_base = mem->mem.base;
			x86->sib_index = mem->mem.index;
			x86->sib_scale = 1u << scale;
		}
	}
	return true;

fallback: {
	__attribute__((musttail)) return cs_decode_full_insn(handle, code, size, insn, length, request);
}
}
#endif

CAPSTONE_INTERNAL CS_PRESERVE_MOST
__attribute__((section(".cs_x86_att_move_text"), noinline, minsize))
bool X86_decodeATT32Scalar(cs_struct *handle, const uint8_t *code, size_t size,
			   cs_insn *insn, uint16_t *length, cs_record_request request)
{
	if (code && size) {
		const unsigned lead = code[0];
		if ((lead & 0xfd) == 0x89) {
			__attribute__((musttail)) return X86_decodeATT32Move(
				handle, code, size, insn, length, request);
		}
#ifdef __x86_64__
		if (lead == 0x8d || (lead & 0xfd) == 0x88) {
			__attribute__((musttail)) return X86_decodeATT32AddressScalar(
				handle, code, size, insn, length, request);
		}
#endif
		if (lead == 0x83 || lead == 0x85) {
			__attribute__((musttail)) return X86_decodeATT32Alu(
				handle, code, size, insn, length, request);
		}
	}
	__attribute__((musttail)) return cs_decode_full_insn(handle, code, size,
							    insn, length, request);
}

#ifdef X86_AARCH64_ATT_MISS_WRAP
/* The private i386 reader already has an output miss call. Keep its normal
 * layout and extend that call only in the mixed AArch64 link. */
CAPSTONE_INTERNAL CS_PRESERVE_MOST
__attribute__((section(".cs_x86_att_miss_text"), noinline, minsize))
bool __wrap_X86_decodeI386Full(cs_struct *handle, const uint8_t *code,
				  size_t size, cs_insn *insn, uint16_t *length,
				  bool batch)
{
	if (CS_DECODE_UNLIKELY(handle->syntax == CS_OPT_SYNTAX_ATT)) {
		const unsigned opcode = code[0];
		if ((opcode & 0xf0) == 0x80) {
			__attribute__((musttail)) return X86_decodeATT32Scalar(
				handle, code, size, insn, length, batch);
		}
		if (opcode - 0x50 < 16 || opcode == 0x90 || opcode == 0xcc ||
		    opcode == 0x66 || opcode == 0xf3 || opcode == 0xc5) {
			__attribute__((musttail)) return X86_decodeATT32Record(
				handle, code, size, insn, length, batch);
		}
	}
	__attribute__((musttail)) return cs_decode_full_insn(
		handle, code, size, insn, length, batch);
}
#endif

#ifdef __x86_64__
#include "X86ATT32Vex2Codecs.h"
#pragma clang section text = ".cs_x86_att_legacy32_text" rodata = ".cs_x86_att_legacy32_rodata"
#include "X86SimpleOutput.h"
#include "X86GenSimpleOutput.inc"
#include "X86VectorRegisterWriter.h"
#include "X86ATT32LegacyOutput.h"
#include "X86ATT32WordShuffle.h"

static __attribute__((noinline, minsize, section(".cs_x86_i386_vmovd_text"))) bool
writeATT32VmovdOrCodec(cs_struct *handle, const uint8_t *code, size_t size,
		     cs_insn *insn, uint16_t *length)
{
	if (isI386VexMovdRegister(code, size) &&
	    (!insn->detail || (handle->detail_opt & CS_OPT_ON)) &&
	    (handle->printer == X86_printATT32Vector || handle->printer == X86_ATT_printInst))
		return writeATT32MovdRegister(code, insn, length);
	__attribute__((musttail)) return writeATT32Vex2Codec(
		handle, code, size, insn, length);
}
#endif
