/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifdef CAPSTONE_HAS_X86
/* Keep this optional static member out of the ordinary ELF decoder sections. */
#if defined(__ELF__) && defined(__clang__)
#pragma clang section text=".cs_x86_i386_text" rodata=".cs_x86_i386_rodata"
#endif
#ifdef X86_I386_PACKED_RELATIVE
/* Preserve the following mixed-backend text addresses. */
__asm__(".pushsection .cs_x86_i386_text,\"ax\",@progbits\n"
    ".subsection 1\n"
    ".fill 16, 1, 0x90\n"
    ".popsection");
#endif
#include "../../cs_priv.h"
#include "X86ScanAdapter.h"
#if !defined(CAPSTONE_DIET) && !defined(CAPSTONE_X86_REDUCE) && \
	defined(CAPSTONE_USE_SYS_DYN_MEM) && \
	!defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE) && \
	!defined(_WIN32_WCE)
#include "X86OutputOptions.h"
#include "X86SimpleOutput.h"
#include "X86GenSimpleOutput.inc"
#include "X86VectorRegisterWriter.h"
#define X86_MEMORY32_OUTPUT writeMemory32
#define X86_MEMORY_IMMEDIATE writeMemoryImmediate32
#define X86_IMMEDIATE_WIDE 0
#include "X86MemoryOutputImpl.h"
#undef X86_IMMEDIATE_WIDE
#undef X86_MEMORY_IMMEDIATE
#ifdef X86_COPY_I386_MEMORY_FIELDS
/* The base-memory reader has consumed a two-byte opcode and ModR/M
 * header, optionally followed by a SIB and a one- or four-byte displacement. */
static inline void copyMemory32Bytes(uint8_t *out, const uint8_t *code,
				     unsigned offset, unsigned disp_size)
{
	memcpy(out, code, 2);
	if (offset == 3)
		out[2] = code[2];
	if (disp_size == 1)
		out[offset] = code[offset];
	else if (disp_size == 4)
		memcpy(out + offset, code + offset, 4);
}

#define X86_COPY_MEMORY_BYTES(out, code, length, offset, disp_size) \
	copyMemory32Bytes(out, code, offset, disp_size)
#endif
#define X86_BASE_ONLY_SIB
#include "X86MemoryOutputImpl.h"
#undef X86_BASE_ONLY_SIB
#undef X86_COPY_MEMORY_BYTES

#define X86_EXTEND32_MEMORY writeExtendMemory32
#include "X86MemoryOutputImpl.h"
#undef X86_EXTEND32_MEMORY
#include "X86GenExtend32Output.inc"
#include "X86ExtendRegisterOutput.h"

#include "X86GenVex32MemoryOutput.inc"

#define X86_VEX32_MEMORY_WRITE writeVex32Memory
#include "X86Vex32MemoryOutput.h"
#undef X86_VEX32_MEMORY_WRITE

/* 0F B6/B7 and BE/BF read a byte or word and write a 32-bit register.
 * The ordinary i386 address writer owns the memory addressing rules. */
static bool writeExtend32(const uint8_t *code, size_t size, cs_insn *insn,
			  uint16_t *insn_size)
{
	const uint8_t opcode = code[1], mr = code[2];
	const struct X86SimpleOutput *row =
		&x86_extend32[(opcode & 1) | ((opcode & 8) >> 2)];
	if (mr < 0xc0)
		return writeExtendMemory32(code, size, insn, insn_size, row,
					   x86_simple_registers);
	const struct X86SimpleRegister *dst =
		&x86_simple_registers[2][(mr >> 3) & 7];
	const struct X86SimpleRegister *src =
		&(opcode & 1 ? x86_extend32_words :
			       x86_simple_registers[0])[mr & 7];
	writeExtendRegisters(code, 3, insn, insn_size, row, dst, src, 0, opcode,
			     mr, true);
	return true;
}

static bool writeExtraOutput32(cs_struct *handle, const uint8_t *code,
			       size_t size, cs_insn *insn, uint16_t *insn_size)
{
	/* C4/C5 introduce VEX. The /0 forms of C6/C7 encode MOV r/m, immediate. */
	if ((code[0] & 0xfc) != 0xc4)
		return code[0] == 0x0f && size >= 3 &&
		       (code[1] & 0xf6) == 0xb6 &&
		       !X86_OUTPUT_UNSUPPORTED(handle, false) &&
		       writeExtend32(code, size, insn, insn_size);
	if (X86_OUTPUT_UNSUPPORTED(handle, false))
		return false;
	if (code[0] & 2) {
		if (size < 2 || code[1] >= 0xc0 || (code[1] & 0x38))
			return false;
		const unsigned opcode = 0x88 | (code[0] & 1);
#ifdef X86_I386_MODRM_PLANS
		const unsigned row = (x86_i386_modrm_plans[0][opcode] &
				      X86_SCALAR_PLAN_MASK) >> 2;
#else
		const unsigned row = x86_simple_plans[0][0][opcode] >> 2;
#endif
		return writeMemoryImmediate32(code, size, insn, insn_size,
					      &x86_simple_outputs[row],
					      x86_simple_registers);
	}
	const unsigned prefix = code[0] == 0xc5 ? 2 : 3;
	/* LDS/LES, extended registers and W=1 retain the
     * canonical reader. The admitted rows use only XMM/YMM0..7. */
	if (size < prefix + 2 ||
	    (prefix == 2 ?
		     (code[1] & 0xc0) != 0xc0 :
		     (code[1] & 0xe0) != 0xe0 || (code[2] & 0xc0) != 0x40))
		return false;
	if (code[prefix + 1] < 0xc0)
		return prefix == 2 &&
		       writeVex32Memory(code, size, insn, insn_size);
	if (!X86_writeVectorOutput(code, size, insn, insn_size, NULL, true))
		return false;
	if (insn->detail) {
		insn->detail->x86.rex = 0;
		insn->detail->x86.addr_size = 4;
	}
	return true;
}

#define X86_FIXED_OUTPUT tryOutput32
#define X86_FIXED_WIDE false
#define X86_OUTPUT_MISS writeExtraOutput32
#include "X86SimpleOutputImpl.h"
#undef X86_OUTPUT_MISS
#undef X86_FIXED_WIDE
#undef X86_FIXED_OUTPUT
#if defined(X86_I386_MODRM_PLANS) && defined(CAPSTONE_X86_ATT_PRIVATE_RECORDS)
#define X86_I386_ROUTE_PRINTER
#else
#define CS_DECODE_TRY_OUTPUT tryOutput32
#endif
#ifdef CAPSTONE_X86_ATT_PRIVATE_RECORDS
CAPSTONE_INTERNAL CS_PRESERVE_MOST bool
cs_decode_full_insn(cs_struct *handle, const uint8_t *code, size_t size,
		    cs_insn *insn, uint16_t *length, bool batch);

CAPSTONE_INTERNAL CS_PRESERVE_MOST __attribute__((weak)) bool
X86_decodeATT32Scalar(cs_struct *handle, const uint8_t *code, size_t size,
		    cs_insn *insn, uint16_t *length, bool batch);

CAPSTONE_INTERNAL CS_PRESERVE_MOST __attribute__((weak)) bool
X86_decodeATT32Record(cs_struct *handle, const uint8_t *code, size_t size,
		      cs_insn *insn, uint16_t *length, bool batch);

#ifdef __x86_64__
CAPSTONE_INTERNAL CS_PRESERVE_MOST bool
X86_decodeATT32VectorMiss(cs_struct *handle, const uint8_t *code, size_t size,
			  cs_insn *insn, uint16_t *length, bool batch);

CAPSTONE_INTERNAL CS_PRESERVE_MOST __attribute__((weak)) bool
X86_decodeATTWordShuffle32(cs_struct *handle, const uint8_t *code, size_t size,
			   cs_insn *insn, uint16_t *length, bool batch);

/* Keep out-of-line copies of the lane writer's formatting helpers with it. */
#pragma clang section text = ".cs_x86_att_vex3_output_text" rodata = ".cs_x86_att_vex3_output_rodata"
#include "X86ATT32Vex3Lanes.h"
#pragma clang section text = ".cs_x86_i386_text" rodata = ".cs_x86_i386_rodata"

/* This TU only contributes the reserved slot when private AT&T output is linked. */
__attribute__((used, retain, aligned(1), section(".cs_x86_att_extra_slot")))
static const unsigned char att32_extra_slot[0x4a8] = { 0 };

/* The caller has taken the existing non-Intel output miss edge. */
static CS_PRESERVE_MOST
__attribute__((section(".cs_x86_att_vex3_lanes_text"), noinline, minsize))
bool decodeATTExtra32(cs_struct *handle, const uint8_t *code, size_t size,
		      cs_insn *insn, uint16_t *length, bool batch)
{
	if (handle->syntax != CS_OPT_SYNTAX_ATT || batch || handle->no_text ||
	    handle->mode != CS_MODE_32 || handle->imm_unsigned || handle->mnem_list ||
	    handle->doing_mem || handle->disasm != X86_getInstruction ||
	    handle->insn_id != X86_get_insn_id || handle->post_printer != X86_postprinter ||
	    cs_vsnprintf != cs_default_vsnprintf)
		goto fallback;

	const unsigned lead = code[0];
	const bool push = lead == 0x68 || lead == 0x6a;
	const bool ret = (lead & 0xfe) == 0xc2;
	const struct X86SimpleOutput *row = NULL;
	unsigned count, imm_size;
	uint32_t magnitude;
	int64_t immediate;
	bool negative = false;
	if (push || ret) {
		imm_size = push ? (lead == 0x6a ? 1 : 4) : (lead == 0xc2 ? 2 : 0);
		count = 1 + imm_size;
		if (size < count)
			goto fallback;
		switch (imm_size) {
		case 1:
			immediate = (int8_t)code[1];
			break;
		case 2:
			immediate = (unsigned)code[1] | (unsigned)code[2] << 8;
			break;
		case 4:
			immediate = (uint32_t)X86_readDisp32(code + 1);
			break;
		default:
			immediate = 0;
			break;
		}
		negative = immediate < 0;
		magnitude = negative ? (uint32_t)-immediate : (uint32_t)immediate;
	} else {
		const bool escaped = lead == 0x0f;
		if (escaped && size < 2)
			goto fallback;
		const unsigned opcode = code[escaped];
		if (escaped ? (opcode & 0xf0) != 0x80 :
			      opcode - 0x70 >= 16 && opcode - 0xe8 >= 2 && opcode != 0xeb) {
			if (!escaped && opcode == 0xc4 &&
			    writeATT32Vex3Lane(handle, code, size, insn, length))
				return true;
			if (lead == 0xf2 && size >= 5 && code[1] == 0x0f &&
			    code[2] == 0x70 && X86_decodeATTWordShuffle32) {
				__attribute__((musttail)) return X86_decodeATTWordShuffle32(
					handle, code, size, insn, length, batch);
			}
			goto fallback;
		}
#ifdef X86_I386_MODRM_PLANS
		const unsigned plan = x86_i386_modrm_plans[escaped][opcode] & X86_SCALAR_PLAN_MASK;
#else
		const unsigned plan = x86_simple_plans[0][escaped ? 3 : 0][opcode];
#endif
		if ((plan & 3) != X86_SIMPLE_RELATIVE)
			goto fallback;
		row = &x86_simple_outputs[plan >> 2];
		imm_size = row->imm_size;
		count = row->imm_offset + imm_size;
		if (size < count)
			goto fallback;
		const uint8_t *bytes = code + row->imm_offset;
		const int32_t delta = imm_size == 1 ? (int8_t)*bytes : X86_readDisp32(bytes);
		magnitude = X86_relativeBranchTarget(CS_MODE_32, insn->address,
						     count, delta, imm_size);
		immediate = magnitude;
	}

	insn->id = row ? row->id : push ? X86_INS_PUSH : X86_INS_RET;
	insn->size = *length = count;
	memcpy(insn->bytes, code, count);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	if (row) {
		memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
		if (lead == 0xe8)
			insn->mnemonic[4] = 'l';
	} else if (push) {
		memcpy(insn->mnemonic, "pushl", 5);
	} else {
		memcpy(insn->mnemonic, "retl", 4);
	}

	memset(insn->op_str, 0, sizeof(insn->op_str));
	if (imm_size) {
		char *out = insn->op_str;
		if (!row)
			*out++ = '$';
		if (negative)
			*out++ = '-';
		if (magnitude <= HEX_THRESHOLD) {
			*out = '0' + magnitude;
		} else {
			memcpy(out, "0x", 2);
			out += 2;
			for (int shift = (31 - __builtin_clz(magnitude)) & ~3; shift >= 0; shift -= 4)
				*out++ = "0123456789abcdef"[(magnitude >> shift) & 15];
		}
	}

	if (insn->detail) {
		cs_detail *detail = insn->detail;
		cs_x86 *x86 = &detail->x86;
		if (!(handle->detail_opt & CS_OPT_ON)) {
			memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
			return true;
		}
		if (row) {
			X86_writeSimpleDetail(detail, row, code[lead == 0x0f], 0, 0,
					     row->ops[0].reg, row->ops[1].reg);
			if (lead == 0x0f) {
				x86->opcode[0] = lead;
				x86->opcode[1] = code[1];
			}
		} else {
			memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
			detail->regs_read[0] = detail->regs_write[0] = X86_REG_ESP;
			detail->regs_read_count = detail->regs_write_count = 1 + ret;
			detail->groups_count = 1 + ret;
			if (ret) {
				detail->regs_read[1] = X86_REG_SS;
				detail->regs_write[1] = X86_REG_EIP;
				detail->groups[0] = X86_GRP_RET;
				detail->groups[1] = X86_GRP_NOT64BITMODE;
			} else {
				detail->groups[0] = X86_GRP_NOT64BITMODE;
			}
			x86->opcode[0] = lead;
			x86->addr_size = 4;
			if (imm_size) {
				x86->encoding.imm_offset = 1;
				x86->encoding.imm_size = imm_size;
				x86->op_count = 1;
				x86->operands[0].size = 4;
			}
		}
		if (imm_size) {
			x86->operands[0].type = X86_OP_IMM;
			x86->operands[0].imm = immediate;
		}
	}
	return true;

fallback: {
	__attribute__((musttail)) return cs_decode_full_insn(handle, code, size, insn, length, batch);
}
}

#endif

#ifdef __x86_64__
#include "X86ATT32Options.h"
#include "X86ATTMemoryOutput.h"

CAPSTONE_INTERNAL __attribute__((weak)) void
X86_printATT32Vector(MCInst *mi, SStream *stream, void *info);

static CS_PRESERVE_MOST
__attribute__((section(".cs_x86_att32_register_add"), noinline, minsize))
bool decodeATT32RegisterAdd(cs_struct *handle, const uint8_t *code, size_t size,
                            cs_insn *insn, uint16_t *length, bool batch)
{
	if (size < 2 || code[0] != 0x01 || code[1] < 0xc0) {
		__attribute__((musttail)) return decodeATTExtra32(
			handle, code, size, insn, length, batch);
	}
	if (X86_ATT32_EXTRA_UNSUPPORTED(handle, batch) ||
	    (handle->printer != X86_ATT_printInst && handle->printer != X86_printATT32Vector)) {
		__attribute__((musttail)) return cs_decode_full_insn(
			handle, code, size, insn, length, batch);
	}

	const unsigned modrm = code[1];
	const struct X86SimpleRegister *src = &x86_simple_registers[2][(modrm >> 3) & 7];
	const struct X86SimpleRegister *dst = &x86_simple_registers[2][modrm & 7];
	const struct X86SimpleOutput *row = &x86_simple_outputs[x86_simple_plans[0][0][0x01] >> 2];

	insn->id = row->id;
	insn->size = *length = 2;
	memcpy(insn->bytes, code, 2);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, "addl", 4);
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = writeATTRegister(insn->op_str, src);
	memcpy(out, ", ", 2);
	writeATTRegister(out + 2, dst);

	if (insn->detail) {
		cs_detail *detail = insn->detail;
		memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		if (handle->detail_opt & CS_OPT_ON) {
			X86_fillSimpleDetail(detail, row, code[0], 0, modrm, src->reg, dst->reg);
			/* AT&T reverses the encoding's source and destination. */
			detail->x86.operands[0].access = (cs_ac_type)row->ops[1].access;
			detail->x86.operands[1].access = (cs_ac_type)row->ops[0].access;
		}
	}
	return true;
}

/* Keep the existing scalar and lane output together with their original tables. */
static CS_PRESERVE_MOST
__attribute__((section(".cs_x86_att_plain32_text"), noinline, minsize))
bool decodeATT32EscapeMiss(cs_struct *handle, const uint8_t *code, size_t size,
			  cs_insn *insn, uint16_t *length, bool batch)
{
	if (size >= 2 && code[0] == 0x0f) {
		const unsigned opcode = code[1];
		if ((opcode - 0x10 < 0x70 || opcode == 0xc6 ||
		     (opcode & 0xf6) == 0xb6) &&
		    !X86_ATT32_EXTRA_UNSUPPORTED(handle, batch)) {
			__attribute__((musttail)) return X86_decodeATT32VectorMiss(
				handle, code, size, insn, length, batch);
		}
	}
	__attribute__((musttail)) return decodeATT32RegisterAdd(
		handle, code, size, insn, length, batch);
}
#endif

/* Keep the Intel entry small by outlining the alternate printer selection. */
#if defined(X86_I386_ROUTE_PRINTER)
static CS_PRESERVE_MOST
__attribute__((noinline, minsize)) bool
#else
static inline __attribute__((always_inline)) bool
#endif
decodeOtherPrinter32(cs_struct *handle, const uint8_t *code, size_t size,
		     cs_insn *insn, uint16_t *length, bool batch)
{
	const unsigned opcode = code[0];
	if (handle->syntax == CS_OPT_SYNTAX_ATT && (opcode & 0xf0) == 0x80 &&
	    X86_decodeATT32Scalar)
		return X86_decodeATT32Scalar(handle, code, size, insn, length, batch);
	if (handle->syntax == CS_OPT_SYNTAX_ATT && X86_decodeATT32Record &&
	    (opcode - 0x50 < 16 || opcode == 0x90 || opcode == 0xcc ||
		 (opcode == 0x66 || opcode == 0xf3 || opcode == 0xc5)))
		return X86_decodeATT32Record(handle, code, size, insn, length, batch);
#ifdef __x86_64__
	return decodeATT32EscapeMiss(handle, code, size, insn, length, batch);
#else
	return cs_decode_full_insn(handle, code, size, insn, length, batch);
#endif
}

static inline __attribute__((always_inline)) bool
decodeOutputMiss32(cs_struct *handle, const uint8_t *code, size_t size,
		   cs_insn *insn, uint16_t *length, bool batch)
{
	if (handle->printer == X86_Intel_printInst) {
#ifdef X86_I386_ROUTE_PRINTER
		if (tryOutput32(handle, code, size, insn, length))
			return true;
#endif
		return X86_decodeOutputMiss32(handle, code, size, insn, length, batch);
	}
	return decodeOtherPrinter32(handle, code, size, insn, length, batch);
}
#define CS_DECODE_OUTPUT_MISS decodeOutputMiss32
#else
#define CS_DECODE_OUTPUT_MISS X86_decodeOutputMiss32
#endif
#include "../../cs_disasm_internal.h"
#undef CS_DECODE_OUTPUT_MISS

#if defined(CAPSTONE_X86_PUBLIC_FIXED_RECORD) || defined(CAPSTONE_X86_DIRECT_PUBLIC_RECORD)
bool X86_decodeFixedRecord32(cs_struct *handle, const uint8_t *code, size_t size,
			     cs_insn *insn, uint16_t *length)
{
	return decode_insn(handle, code, size, insn, length, false, false);
}
#endif
#endif

CAPSTONE_INTERNAL bool X86_disasmIter32(csh ud, const uint8_t **code,
					size_t *size, uint64_t *address,
					cs_insn *insn)
{
#if defined(CS_DECODE_TRY_OUTPUT) || defined(X86_I386_ROUTE_PRINTER)
	cs_struct *handle = (cs_struct *)(uintptr_t)ud;
	if (handle && handle->arch == CS_ARCH_X86 &&
	    handle->mode == CS_MODE_32 && !handle->no_text)
		return cs_disasm_iter_core(ud, code, size, address, insn);
#endif
	return X86_disasmIter(ud, code, size, address, insn);
}
#ifdef X86_MIXED_PUBLIC_AMD64_TEXT
/* The mixed public caller already checked the handle, ISA, width and text
 * option. Individual record writers still check the live formatter hooks. */
CAPSTONE_INTERNAL __attribute__((nouwtable, section(".cs_x86_public_amd64_text")))
bool X86_disasmIterPrepared32(csh ud, const uint8_t **code, size_t *size,
				uint64_t *address, cs_insn *insn)
{
	return cs_disasm_iter_valid((cs_struct *)(uintptr_t)ud, code, size,
				    address, insn, false);
}
#endif

#endif
