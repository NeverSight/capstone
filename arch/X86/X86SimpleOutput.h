/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_SIMPLE_OUTPUT_H
#define CS_X86_SIMPLE_OUTPUT_H

#include <stddef.h>
#include <string.h>
#include <capstone/capstone.h>
#include "../../utils.h"

/* The generated records describe the same register operands and implicit
 * effects as the ordinary Intel printer. Only the public x86 prefix of the
 * detail allocation belongs to this decoder. */
struct X86SimpleOperand {
	uint16_t reg;
	uint8_t size;
	uint8_t access;
};

/* All generated operand spellings, including their terminator, fit here. */
enum { X86_SIMPLE_OPERAND_CAPACITY = 12 };

struct X86SimpleOutput {
	unsigned int id;
	char mnemonic[12];
#ifdef CAPSTONE_X86_COMPACT_SCALAR_ROWS
	char operands[X86_SIMPLE_OPERAND_CAPACITY];
	uint8_t groups[4];
#else
	char operands[20];
#endif
	uint64_t flags;
	uint16_t reads[4];
	uint16_t writes[4];
#ifndef CAPSTONE_X86_COMPACT_SCALAR_ROWS
	uint8_t groups[4];
#endif
	uint8_t read_count, write_count, group_count, operand_count;
	uint8_t address_size, modrm_offset, imm_offset, imm_size;
	struct X86SimpleOperand ops[2];
};

struct VectorOutputRow {
	uint16_t id;
	char mnemonic[16];
	uint8_t group_count, groups[4], access[4], immediate;
};

struct X86SimpleRegister {
	uint16_t reg;
	uint8_t length;
	char name[8];
};

enum X86SimpleForm {
	X86_SIMPLE_FIXED,
	X86_SIMPLE_RM_REG,
	X86_SIMPLE_REG_RM,
	X86_SIMPLE_RELATIVE,
};

/* This plan gets its ALU row from ModR/M.reg. Its low bits select the
 * same register-only operand check as a register pair. */
#if defined(X86_AMD64_MODRM_PLANS) || defined(X86_I386_MODRM_PLANS)
#define X86_SCALAR_PLAN_MASK 0x07ffu
#else
#define X86_SCALAR_PLAN_MASK UINT16_MAX
#endif
#define X86_PLAN_GROUP1_IMMEDIATE ((X86_SCALAR_PLAN_MASK & ~3u) | X86_SIMPLE_REG_RM)

/* The vector escape uses the next reserved plan and has no register-pair ModR/M. */
#define X86_PLAN_PUSH_IMMEDIATE ((X86_SCALAR_PLAN_MASK & ~7u) | X86_SIMPLE_FIXED)
#define X86_PLAN_VECTOR X86_SCALAR_PLAN_MASK
#define X86_PLAN_SHIFT_IMM8 ((X86_SCALAR_PLAN_MASK & ~3u) | X86_SIMPLE_RM_REG)
#define X86_PLAN_MOV_REG_IMM32 ((X86_SCALAR_PLAN_MASK & ~3u) | X86_SIMPLE_FIXED)

CAPSTONE_INTERNAL bool
X86_writeMemoryOutput(const uint8_t *code, size_t size, cs_insn *insn,
		      uint16_t *insn_size, const struct X86SimpleOutput *row,
		      const struct X86SimpleRegister regs[4][16]);

CAPSTONE_INTERNAL void X86_writeImmediateOutput(
	const uint8_t *code, cs_insn *insn, uint16_t *insn_size, uint8_t rex,
	const struct X86SimpleOutput *row, const struct X86SimpleRegister *reg);

CAPSTONE_INTERNAL bool
X86_writeVectorOutput(const uint8_t *code, size_t size, cs_insn *insn,
		      uint16_t *insn_size, const struct X86SimpleRegister *regs,
		      bool wide);

#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
/* The Intel AMD64 iterator checked the live options and hooks. */
CAPSTONE_INTERNAL bool
X86_writeAdmittedVector64(const uint8_t *code, size_t size, cs_insn *insn,
			  uint16_t *insn_size,
			  const struct X86SimpleRegister *regs, bool wide);

CAPSTONE_INTERNAL bool X86_writeMaskCopy64(const uint8_t *code, cs_insn *insn,
					   uint16_t *length);
CAPSTONE_INTERNAL bool X86_writeScalarTransfer64(const uint8_t *code,
						 size_t size, unsigned prefix,
						 cs_insn *insn,
						 uint16_t *length);

CAPSTONE_INTERNAL bool X86_writeVexLaneMemory64(const uint8_t *code,
						size_t size, cs_insn *insn,
						uint16_t *length);

CAPSTONE_INTERNAL bool
X86_writeAdmittedMemory64(const uint8_t *code, size_t size, unsigned prefix,
			  cs_insn *insn, uint16_t *length,
			  const struct X86SimpleRegister *regs);

CAPSTONE_INTERNAL bool
X86_writeLegacyVectorOutput32(const uint8_t *code, size_t size, cs_insn *insn,
			      uint16_t *length,
			      const struct X86SimpleRegister *regs, bool wide);
#endif

/* The caller has identified a VEX prefix in the fixed-mode iterator. */
CAPSTONE_INTERNAL bool
X86_writeVexRegisterImmediate(cs_struct *handle, const uint8_t *code,
			      size_t size, cs_insn *insn, uint16_t *insn_size,
			      const struct X86SimpleRegister regs[4][16],
			      bool wide);

CAPSTONE_INTERNAL bool
X86_writeVexOutputMiss(cs_struct *handle, const uint8_t *code, size_t size,
		    cs_insn *insn, uint16_t *insn_size,
		    const struct X86SimpleRegister regs[4][16], bool wide);

/* Six bytes, bare EVEX, register ModR/M and 64-bit mode were checked by the iterator. */
CAPSTONE_INTERNAL bool X86_writePlainEvexRegisters(cs_struct *handle,
						   const uint8_t *code,
						   size_t size, cs_insn *insn,
						   uint16_t *insn_size);
/* The iterator checked the ten-byte RIP-relative encoding and 64-bit mode. */
CAPSTONE_INTERNAL bool X86_writeEvexRipMemory(cs_struct *handle,
					      const uint8_t *code,
					      cs_insn *insn,
					      uint16_t *insn_size);
/* Externalizing the broadcast reader preserves Clang's surrounding code.
 * Other compilers retain the established static reader. */
#if defined(__clang__)
#define CAPSTONE_X86_EVEX_MEMORY_OUTPUT
CAPSTONE_INTERNAL bool
X86_writeEvexMemoryOutput(const uint8_t *code, size_t size, cs_insn *insn,
			  uint16_t *insn_size,
			  const struct X86SimpleRegister *regs);

/* The EVEX dispatcher checked map 2 and the six-byte extent. */
CAPSTONE_INTERNAL bool X86_writeEvexFmaMemory64(const uint8_t *code, size_t size,
	cs_insn *insn, uint16_t *insn_size, const struct X86SimpleRegister *regs);

/* These private entries require six bytes, checked by writeEvexOutput. */
CAPSTONE_INTERNAL bool
X86_writeEvexMemoryDispatch(const uint8_t *code, size_t size, cs_insn *insn,
			    uint16_t *insn_size,
			    const struct X86SimpleRegister *regs);
CAPSTONE_INTERNAL bool
X86_writeEvexBroadcastPrechecked(const uint8_t *code, size_t size,
				 cs_insn *insn, uint16_t *insn_size,
				 const struct X86SimpleRegister *regs);

#endif

static inline char *X86_writeDisp8(char *out, int displacement)
{
	if (displacement) {
		const unsigned magnitude = displacement < 0 ? -displacement :
							      displacement;
		memcpy(out, displacement < 0 ? " - " : " + ", 3);
		out += 3;
		if (magnitude <= HEX_THRESHOLD) {
			*out++ = (char)('0' + magnitude);
		} else {
			static const char digits[] = "0123456789abcdef";
			memcpy(out, "0x", 2);
			out += 2;
			if (magnitude >= 16)
				*out++ = digits[magnitude >> 4];
			*out++ = digits[magnitude & 15];
		}
	}
	return out;
}

#if defined(X86_SHORT_MEMORY_ENCODING_COPY) || defined(X86_AMD64_PACKED_HEX) || \
	defined(X86_SSE32_PADDED_HEX)
#include <emmintrin.h>
#include "../../MathExtras.h"

extern __attribute__((visibility("hidden"))) const __m128i x86_memory_hex_masks;

/* The caller has cleared the buffer and left room for eight digits.
 * Padding after the significant digits stays zero until the suffix is written. */
CAPSTONE_INTERNAL char *X86_writeCommonDisplacement(char *out, int32_t disp);

#ifdef X86_AMD64_OUTLINE_PACKED_HEX
#define X86_writePaddedDisplacement X86_writeCommonDisplacement
#else
static inline char *X86_writePaddedDisplacement(char *out, int32_t disp)
{
	if (disp >= -128 && disp <= 127)
		return X86_writeDisp8(out, disp);

	memcpy(out, disp < 0 ? " - 0x" : " + 0x", 5);
	out += 5;
	const uint32_t magnitude = disp < 0 ? 0u - (uint32_t)disp :
						   (uint32_t)disp;
	const __m128i ordered = _mm_cvtsi32_si128((int)__builtin_bswap32(magnitude));
	const __m128i masks = x86_memory_hex_masks;
	const __m128i nibbles = _mm_and_si128(
		_mm_unpacklo_epi8(_mm_srli_epi16(ordered, 4), ordered),
		_mm_shuffle_epi32(masks, _MM_SHUFFLE(0, 0, 0, 0)));
	const __m128i letters = _mm_cmpgt_epi8(
		nibbles, _mm_shuffle_epi32(masks, _MM_SHUFFLE(1, 1, 1, 1)));
	const __m128i ascii = _mm_add_epi8(
		_mm_add_epi8(nibbles, _mm_shuffle_epi32(masks, _MM_SHUFFLE(2, 2, 2, 2))),
		_mm_and_si128(letters, _mm_shuffle_epi32(masks, _MM_SHUFFLE(3, 3, 3, 3))));
	const unsigned leading = CountLeadingZeros_32(magnitude) / 4;
	const uint64_t digits = (uint64_t)_mm_cvtsi128_si64(ascii) >> (leading * 8);
	memcpy(out, &digits, sizeof(digits));
	return out + 8 - leading;
}
#endif
#endif

/* The caller owns index admission, including the public EIZ/RIZ spelling. */
static inline char *X86_writeScaledIndex(char *out,
					 const struct X86SimpleRegister *index,
					 unsigned scale_bits)
{
	memcpy(out, " + ", 3);
	out += 3;
	memcpy(out, index->name, sizeof(index->name));
	out += index->length;
	if (scale_bits) {
		*out++ = '*';
		*out++ = (char)('0' + (1u << scale_bits));
	}
	return out;
}

static inline int32_t X86_readDisp32(const uint8_t *p)
{
	return (int32_t)((uint32_t)p[0] | (uint32_t)p[1] << 8 |
			 (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24);
}

#ifdef X86_VEX_HEX_BYTE_PAIRS
#include "../../MathExtras.h"
static const char x86_hex_byte_pairs[] =
	"000102030405060708090a0b0c0d0e0f"
	"101112131415161718191a1b1c1d1e1f"
	"202122232425262728292a2b2c2d2e2f"
	"303132333435363738393a3b3c3d3e3f"
	"404142434445464748494a4b4c4d4e4f"
	"505152535455565758595a5b5c5d5e5f"
	"606162636465666768696a6b6c6d6e6f"
	"707172737475767778797a7b7c7d7e7f"
	"808182838485868788898a8b8c8d8e8f"
	"909192939495969798999a9b9c9d9e9f"
	"a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
	"b0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
	"c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
	"d0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
	"e0e1e2e3e4e5e6e7e8e9eaebecedeeef"
	"f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
#endif

static inline char *X86_writeDisplacement(char *out, int32_t displacement)
{
	if (displacement >= -128 && displacement <= 127)
		return X86_writeDisp8(out, displacement);
	memcpy(out, displacement < 0 ? " - 0x" : " + 0x", 5);
	out += 5;
	uint32_t magnitude = displacement < 0 ? 0u - (uint32_t)displacement :
						(uint32_t)displacement;
#ifdef X86_VEX_HEX_BYTE_PAIRS
	unsigned bits = (32u - CountLeadingZeros_32(magnitude) + 3u) & ~3u;
	if (bits & 4) {
		bits -= 4;
		*out++ = x86_hex_byte_pairs[2 * (magnitude >> bits) + 1];
	}
	while (bits) {
		bits -= 8;
		memcpy(out, x86_hex_byte_pairs + 2 * ((magnitude >> bits) & 255), 2);
		out += 2;
	}
	return out;
#else
	char digits[8], *start = digits + sizeof(digits);
	do {
		*--start = "0123456789abcdef"[magnitude & 15];
		magnitude >>= 4;
	} while (magnitude);
	const size_t length = (size_t)(digits + sizeof(digits) - start);
	memcpy(out, start, length);
	return out + length;
#endif
}

/* The first 16 bytes contain the ID followed by the complete spelling.
 * Shifting the ID away also supplies the four trailing zero bytes without
 * loading any operand data. Keep the rest of the public field cleared. */
static inline void X86_writeSimpleHeader(cs_insn *insn,
					 const struct X86SimpleOutput *row)
{
#ifdef X86_AMD64_PACKED_HEX
	_Static_assert(offsetof(struct X86SimpleOutput, mnemonic) == 4 &&
		       sizeof(row->mnemonic) == 12 && sizeof(insn->mnemonic) == 32,
		       "simple mnemonic layout");
	__m128i entry;
	memcpy(&entry, row, sizeof(entry));
	insn->id = (unsigned)_mm_cvtsi128_si32(entry);
	entry = _mm_srli_si128(entry, 4);
	memcpy(insn->mnemonic, &entry, sizeof(entry));
	memset(insn->mnemonic + sizeof(entry), 0,
	       sizeof(insn->mnemonic) - sizeof(entry));
#else
	insn->id = row->id;
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
#endif
}

#if defined(__GNUC__)
__attribute__((always_inline))
#endif
static inline void X86_fillSimpleDetail(cs_detail *detail,
					 const struct X86SimpleOutput *row,
					 uint8_t opcode, uint8_t rex,
					 uint8_t modrm, uint16_t first,
					 uint16_t second)
{
	memcpy(detail->regs_read, row->reads, sizeof(row->reads));
	memcpy(detail->regs_write, row->writes, sizeof(row->writes));
	memcpy(detail->groups, row->groups, sizeof(row->groups));
	detail->regs_read_count = row->read_count;
	detail->regs_write_count = row->write_count;
	detail->groups_count = row->group_count;
	cs_x86 *x86 = &detail->x86;
	x86->addr_size = row->address_size;
	x86->opcode[0] = opcode;
	x86->eflags = row->flags;
	x86->rex = rex;
	x86->modrm = modrm;
	x86->encoding.modrm_offset = row->modrm_offset;
	x86->encoding.imm_offset = row->imm_offset;
	x86->encoding.imm_size = row->imm_size;
	x86->op_count = row->operand_count;
	for (unsigned i = 0; i < x86->op_count; ++i) {
		cs_x86_op *op = &x86->operands[i];
		op->type = X86_OP_REG;
		op->reg = (x86_reg)(i ? second : first);
		op->size = row->ops[i].size;
		op->access = (cs_ac_type)row->ops[i].access;
	}
}

static inline void X86_writeSimpleDetail(cs_detail *detail,
					 const struct X86SimpleOutput *row,
					 uint8_t opcode, uint8_t rex,
					 uint8_t modrm, uint16_t first,
					 uint16_t second)
{
	memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
	X86_fillSimpleDetail(detail, row, opcode, rex, modrm, first, second);
}

#endif
