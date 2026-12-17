/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_SIMPLE_OUTPUT_IMPL_H
#define CS_X86_SIMPLE_OUTPUT_IMPL_H

/* The register rows distinguish AH..BH from SPL..DIL when a REX prefix is
 * present. Memory admission and bounds checks belong to the address writer. */
#if defined(X86_FIXED_OUTPUT) && defined(__x86_64__) && defined(__SSE2__) && \
	!defined(__KERNEL__)
#include <emmintrin.h>
#include "../../MathExtras.h"

#ifdef X86_I386_PACKED_RELATIVE
/* A PE32 target fits in eight nibbles. Drop the leading zero digits in
 * a register and store the result without a stack round trip. */
static void writeRelativeHex32(char *out, uint32_t value)
{
	const __m128i bytes = _mm_cvtsi32_si128((int)__builtin_bswap32(value));
	const __m128i nibbles = _mm_and_si128(
		_mm_unpacklo_epi8(_mm_srli_epi16(bytes, 4), bytes),
		_mm_set1_epi8(15));
	const __m128i letters = _mm_cmpgt_epi8(nibbles, _mm_set1_epi8(9));
	const __m128i ascii = _mm_add_epi8(
		_mm_add_epi8(nibbles, _mm_set1_epi8('0')),
		_mm_and_si128(letters, _mm_set1_epi8('a' - '0' - 10)));
	const unsigned leading = CountLeadingZeros_32(value) / 4;
	const uint64_t digits = (uint64_t)_mm_cvtsi128_si64(ascii) >> (leading * 8);
	memcpy(out, "0x", 2);
	memcpy(out + 2, &digits, sizeof(digits));
}
#define X86_FIXED_RELATIVE_HEX writeRelativeHex32
#else
/* The target is above HEX_THRESHOLD. Expand all sixteen nibbles, then use
 * the zero-filled tail to copy its significant digits directly to op_str. */
static void writeRelativeHex(char *out, uint64_t value)
{
	const uint64_t big = __builtin_bswap64(value);
	const __m128i bytes = _mm_loadl_epi64((const __m128i *)(const void *)&big);
	const __m128i nibbles = _mm_and_si128(
		_mm_unpacklo_epi8(_mm_srli_epi16(bytes, 4), bytes),
		_mm_set1_epi8(15));
	const __m128i letters = _mm_cmpgt_epi8(nibbles, _mm_set1_epi8(9));
	const __m128i ascii = _mm_add_epi8(
		_mm_add_epi8(nibbles, _mm_set1_epi8('0')),
		_mm_and_si128(letters, _mm_set1_epi8('a' - '0' - 10)));
	const unsigned leading = CountLeadingZeros_64(value) / 4;
	memcpy(out, "0x", 2);
#if defined(X86_AMD64_PACKED_HEX) && defined(X86_AMD64_REGISTER_HEX)
	/* Move the active digits to the start of the two eight-byte halves.
	 * The byte shift lies in 0..56. Carry the upper half into the low
	 * half through a two-step shift so an unshifted word needs no branch. */
	uint64_t low = (uint64_t)_mm_cvtsi128_si64(ascii);
	uint64_t high = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(ascii, 8));
	const unsigned shift = (leading & 7) * 8;
	if (leading >= 8) {
		low = high >> shift;
		high = 0;
	} else {
		low = (low >> shift) | ((high << 1) << (63 - shift));
		high >>= shift;
	}
	memcpy(out + 2, &low, sizeof(low));
	memcpy(out + 10, &high, sizeof(high));
#else
#ifdef X86_AMD64_PACKED_HEX
	/* Shift the short spelling in a register before storing. A 64-bit
	 * branch target still uses the full-width path below. */
	if (value <= UINT32_MAX) {
		const uint64_t low = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(ascii, 8));
		const uint64_t digits = low >> ((leading - 8) * 8);
		memcpy(out + 2, &digits, sizeof(digits));
		return;
	}
#endif
	char digits[32];
	_mm_storeu_si128((__m128i *)(void *)digits, ascii);
	_mm_storeu_si128((__m128i *)(void *)(digits + 16), _mm_setzero_si128());
	memcpy(out + 2, digits + leading, 16);
#endif
}
#define X86_FIXED_RELATIVE_HEX writeRelativeHex
#endif
#endif

#ifdef X86_MEMORY32_OUTPUT
#include "X86GenIndirectMemory.inc"
#endif
#ifdef X86_FIXED_OUTPUT
#ifdef X86_DIRECT_VECTOR_ENTRY
__attribute__((noinline))
#endif
static bool X86_FIXED_OUTPUT(cs_struct *handle, const uint8_t *code,
			     size_t size, cs_insn *insn, uint16_t *insn_size)
#else
#ifdef CAPSTONE_X86_DEDICATED_OUTPUT
CAPSTONE_INTERNAL
#else
static
#endif
bool X86_trySimpleOutput(cs_struct *handle, const uint8_t *code, size_t size,
			 cs_insn *insn, uint16_t *insn_size)
#endif
{
#ifdef X86_FIXED_OUTPUT
	const bool wide = X86_FIXED_WIDE;
#else
	const bool wide = handle->mode == CS_MODE_64;
#endif
#ifdef X86_AMD64_MODRM_PLANS
	unsigned opcode = code[0], prefix_class = 0;
	uint8_t rex = 0;
	const uint16_t *plans = x86_amd64_modrm_plans[0];
	unsigned descriptor = plans[opcode];
	if (descriptor / X86_AMD64_PREFIX_TAG == 1) {
		if (size < 2)
			return false;
		prefix_class = descriptor & 3;
		rex = prefix_class != 3 ? code[0] : 0;
		plans = x86_amd64_modrm_plans[prefix_class];
		opcode = code[1];
		descriptor = plans[opcode];
	}
	const bool escaped = prefix_class == 3;
	const bool has_rex = rex != 0;
	const unsigned plan = descriptor & X86_SCALAR_PLAN_MASK;
#else
	const bool has_rex = wide && (code[0] & 0xf0) == 0x40;
	const uint8_t rex = has_rex ? code[0] : 0;
	const bool escaped = code[0] == 0x0f;
	const unsigned lead = has_rex || escaped;
	if (size <= lead)
		return false;
	const uint8_t opcode = code[lead];
	const unsigned prefix_class = escaped ? 3 :
				      has_rex ? ((rex & 8) ? 2 : 1) :
						0;
#ifdef X86_I386_MODRM_PLANS
	const uint16_t *plans = x86_i386_modrm_plans[escaped];
	const unsigned descriptor = plans[opcode];
	const unsigned plan = descriptor & X86_SCALAR_PLAN_MASK;
#else
	const unsigned plan = x86_simple_plans[wide][prefix_class][opcode];
#endif
#endif
	if (!plan) {
#ifdef X86_OUTPUT_MISS
		return X86_OUTPUT_MISS(handle, code, size, insn, insn_size);
#else
		return false;
#endif
	}
	const unsigned form = plan & 3;
	uint8_t modrm = 0;
	bool base_memory = false;
	if (form == X86_SIMPLE_RM_REG || form == X86_SIMPLE_REG_RM) {
		if (size < 2u + has_rex)
			return false;
		modrm = code[1 + has_rex];
#ifdef X86_FIXED_INDIRECT
		if (opcode == 0xff &&
		    ((modrm & 0x38) == 0x10 || (modrm & 0x38) == 0x20)) {
			if (X86_OUTPUT_UNSUPPORTED(handle, false))
				return false;
			return X86_FIXED_INDIRECT(code, size, insn, insn_size,
						  rex, modrm);
		}
#endif
#ifdef X86_AMD64_MODRM_PLANS
		if (!(descriptor & (0x1000u << (modrm >> 6))) ||
		    ((descriptor & 0x0800u) && (modrm & 0x38) != 0x30))
			return false;
		base_memory = modrm < 0xc0;
#elif defined(X86_I386_MODRM_PLANS)
		base_memory = modrm < 0xc0;
		if (!(descriptor & (0x1000u << (modrm >> 6))))
			return false;
#else
		if (modrm < 0xc0) {
			/* The generated ALU, TEST and MOV register rows also
             * describe their memory forms. XCHG and immediates
             * require different memory records. */
			const bool alu = opcode < 0x40;
			const bool test_or_mov = (opcode & 0xfe) == 0x84 ||
						 (opcode & 0xfc) == 0x88;
#ifdef X86_MEMORY32_OUTPUT
			const unsigned group = (modrm >> 3) & 7;
			const bool single =
				opcode == 0xff &&
				(group <= 2 || group == 4 || group == 6);
#else
			const bool single = opcode == 0xff &&
					    (modrm & 0x38) == 0x30;
#endif
			if (!alu && !test_or_mov && opcode != 0x8d && !single)
				return false;
			base_memory = true;
		} else if (opcode == 0x8d || opcode == 0xff) {
			return false;
		}
#endif
	}
	if (X86_OUTPUT_UNSUPPORTED(handle, !wide && handle->mode != CS_MODE_32))
		return false;

	if (plan >= X86_PLAN_PUSH_IMMEDIATE) {
		if (plan == X86_PLAN_VECTOR) {
#if defined(X86_FIXED_VEX2) && !defined(X86_DIRECT_VECTOR_ENTRY)
			if (code[0] == 0xc5)
				return X86_FIXED_VEX2(handle, code, size, insn,
						      insn_size);
#endif
#if defined(X86_FIXED_ROUNDED) && !defined(X86_DIRECT_VECTOR_ENTRY)
			if (code[0] == 0x62 && size >= 6 && code[5] >= 0xc0 &&
			    (code[3] & 0x10))
				return X86_FIXED_ROUNDED(code, insn, insn_size);
#endif
#if defined(X86_I386_MODRM_PLANS) && defined(X86_MIXED_PUBLIC_ITER_ROUTE)
			return X86_writeLegacyVectorOutput32(
				code, size, insn, insn_size, x86_simple_registers[3],
				wide);
#else
			return X86_writeVectorOutput(code, size, insn,
						     insn_size,
						     x86_simple_registers[3],
						     wide);
#endif
		}
#if defined(X86_AMD64_MODRM_PLANS) || defined(X86_I386_MODRM_PLANS)
#define X86_SCALAR_IMMEDIATE_ROW(op) ((plans[(op)] & X86_SCALAR_PLAN_MASK) >> 2)
#else
#define X86_SCALAR_IMMEDIATE_ROW(op) (x86_simple_plans[wide][prefix_class][(op)] >> 2)
#endif
		unsigned row;
		const struct X86SimpleRegister *reg = NULL;
		if (plan == X86_PLAN_PUSH_IMMEDIATE) {
			const bool imm8 = opcode == 0x6a;
			if (size < (imm8 ? 2u : 5u))
				return false;
			row = x86_push_rows[wide][imm8];
		} else if (plan == X86_PLAN_MOV_REG_IMM32) {
			if (size < 5u + has_rex)
				return false;
			row = X86_SCALAR_IMMEDIATE_ROW(0x8b);
			reg = &x86_simple_registers[2][((rex & 1) << 3) |
						       (opcode & 7)];
		} else {
			if (size < (opcode == 0x81 ? 6u : 3u) + has_rex)
				return false;
			const unsigned group = (modrm >> 3) & 7;
			row = plan == X86_PLAN_SHIFT_IMM8 ?
				      x86_shift_rows[wide][prefix_class][group] :
				      X86_SCALAR_IMMEDIATE_ROW((group << 3) | 1);
			reg = &x86_simple_registers[(rex & 8) ? 3 : 2]
						   [((rex & 1) << 3) |
						    (modrm & 7)];
		}
#undef X86_SCALAR_IMMEDIATE_ROW
		X86_writeImmediateOutput(code, insn, insn_size, rex,
					 &x86_simple_outputs[row], reg);
		return true;
	}
	const struct X86SimpleOutput *row = &x86_simple_outputs[plan >> 2];
	if (base_memory) {
#ifdef X86_MEMORY32_OUTPUT
		if (opcode == 0xff && (modrm & 0x38) != 0x30) {
			const unsigned group = (modrm >> 3) & 7;
			if (group < 2)
				row = &x86_unary_memory[group];
			else if (group == 2 || group == 4)
				row = &x86_indirect_memory[group == 4];
			else
				return false;
		}
		return X86_MEMORY32_OUTPUT(code, size, insn, insn_size, row,
					   x86_simple_registers);
#else
		return X86_writeMemoryOutput(code, size, insn, insn_size, row,
					     x86_simple_registers);
#endif
	}
	const bool relative = form == X86_SIMPLE_RELATIVE;
	if (relative && size < (size_t)row->imm_offset + row->imm_size)
		return false;
	uint64_t target = 0;
	uint16_t first = row->ops[0].reg, second = row->ops[1].reg;
#ifdef X86_AMD64_PACKED_HEX
	writeSimpleHeader64(insn, row);
#else
	insn->id = row->id;
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
#endif
	memset(insn->op_str, 0, sizeof(insn->op_str));
	insn->bytes[0] = code[0];
	if (form == X86_SIMPLE_FIXED) {
		if (has_rex) {
			// REX-prefixed fixed rows describe low and extended stack registers.
			row += rex & 1;
			first = row->ops[0].reg;
			insn->bytes[1] = opcode;
		}
		memcpy(insn->op_str, row->operands, sizeof(row->operands));
		*insn_size = insn->size = (uint16_t)(1 + has_rex);
	} else if (relative) {
		const uint8_t *bytes = code + row->imm_offset;
		int64_t delta;
		if (row->imm_size == 1) {
			delta = (int8_t)bytes[0];
		} else {
			uint32_t raw = (uint32_t)bytes[0] |
				       ((uint32_t)bytes[1] << 8) |
				       ((uint32_t)bytes[2] << 16) |
				       ((uint32_t)bytes[3] << 24);
			delta = (int32_t)raw;
		}
		const uint16_t length = row->imm_offset + row->imm_size;
		target = X86_relativeBranchTarget(handle->mode, insn->address,
						  length, delta, row->imm_size);
		if (target <= HEX_THRESHOLD) {
			insn->op_str[0] = (char)('0' + target);
		} else {
#ifdef X86_FIXED_RELATIVE_HEX
			X86_FIXED_RELATIVE_HEX(insn->op_str, target);
#else
			char digits[16];
			char *end = digits + sizeof(digits);
			char *p = end;
			uint64_t value = target;
			do {
				*--p = "0123456789abcdef"[value & 15];
				value >>= 4;
			} while (value);
			insn->op_str[0] = '0';
			insn->op_str[1] = 'x';
			memcpy(insn->op_str + 2, p, (size_t)(end - p));
#endif
		}
#ifdef X86_AMD64_PACKED_HEX
		/* Relative instructions consist of opcode bytes followed by
		 * a single signed byte or a four-byte displacement. */
		memcpy(insn->bytes, code, 2);
		if (row->imm_size == 4)
			memcpy(insn->bytes + row->imm_offset, bytes, 4);
#else
#ifdef X86_I386_PACKED_RELATIVE
		/* Admission checked the opcode and the whole displacement. */
		memcpy(insn->bytes, code, 2);
		if (row->imm_size == 4)
			memcpy(insn->bytes + row->imm_offset, bytes, 4);
#else
		memcpy(insn->bytes, code, length);
#endif
#endif
		*insn_size = insn->size = length;
	} else {
		const unsigned width = (opcode & 1) ? ((rex & 8) ? 3 : 2) :
						      has_rex;
		const unsigned reg = ((rex & 4) << 1) | ((modrm >> 3) & 7);
		const unsigned rm = ((rex & 1) << 3) | (modrm & 7);
		const struct X86SimpleRegister *regs =
			x86_simple_registers[width];
		const struct X86SimpleRegister *a =
			&regs[form == X86_SIMPLE_REG_RM ? reg : rm];
		const struct X86SimpleRegister *b =
			&regs[form == X86_SIMPLE_REG_RM ? rm : reg];
		memcpy(insn->op_str, a->name, sizeof(a->name));
		char *separator = insn->op_str + a->length;
		separator[0] = ',';
		separator[1] = ' ';
		memcpy(separator + 2, b->name, sizeof(b->name));
		first = a->reg;
		second = b->reg;
		insn->bytes[1] = code[1];
		if (has_rex)
			insn->bytes[2] = code[2];
		*insn_size = insn->size = 2 + has_rex;
	}
	if (insn->detail) {
		X86_writeSimpleDetail(insn->detail, row, opcode, rex, modrm,
				      first, second);
		if (relative) {
			cs_x86 *x = &insn->detail->x86;
			if (escaped) {
				x->opcode[0] = 0x0f;
				x->opcode[1] = opcode;
			}
			x->operands[0].type = X86_OP_IMM;
			x->operands[0].imm = (int64_t)target;
		}
	}
	return true;
}

#endif
