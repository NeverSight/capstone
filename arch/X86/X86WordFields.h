/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

/* Turn the bytes of an x86 instruction into a word of fixed fields, so that
 * the tables of WordTemplate.h can serve it like an instruction of an
 * instruction set with words. The library and the tool that writes the tables,
 * suite/synctools/x86_templates.cpp, share this code. */

#ifndef CS_X86_WORD_FIELDS_H
#define CS_X86_WORD_FIELDS_H

#include <stdint.h>
#include <string.h>

/* The fields of the word. A register field has the bit of the REX prefix that
 * extends it, and above it whether there is such a prefix at all: that decides
 * between ah and spl. */
enum {
	X86_WORD_RM = 0, /* 5 bits */
	X86_WORD_REG = 5, /* 5 bits */
	X86_WORD_MEMORY = 10, /* ModRM names a memory operand */
	X86_WORD_WIDE = 11, /* REX.W or VEX.W */
	X86_WORD_OPSIZE = 12, /* 66 */
	/* 2 bits: none, F3, F2, lock. For VEX its two bits: none, 66, F3, F2. */
	X86_WORD_REPEAT = 13,
	X86_WORD_ADSIZE = 15, /* 67 */
	X86_WORD_BASE = 16, /* 5 bits: a register, or one of the next two */
	X86_WORD_SEGMENT = 21, /* 3 bits: none, cs, ss, ds, es, fs, gs */
	X86_WORD_SCALE = 24, /* 2 bits */
	X86_WORD_INDEX = 26, /* 4 bits */
	/* There is a SIB byte. The usual way to name rsp alone, without index
	 * and scale, has index 4 without this: any other base shows riz. */
	X86_WORD_SIB = 30,
	X86_WORD_NO_BASE = 31, /* neither a register nor rip */
	X86_WORD_IMMEDIATE = 32, /* 8 bits */
	X86_WORD_SECOND = 40, /* 4 bits: VEX.vvvv, not complemented */
	X86_WORD_LENGTH = 44, /* VEX.L */
};

#define X86_BASE_RIP 16
#define X86_BASE_NONE 17

/* What a REX prefix adds to the word. The bits that extend a register of the
 * address count only if the address has that register. */
#define X86_WORD_REX_REGISTERS \
	(1u << (X86_WORD_RM + 3) | 1u << (X86_WORD_RM + 4) | \
	 1u << (X86_WORD_REG + 3) | 1u << (X86_WORD_REG + 4) | \
	 1u << X86_WORD_WIDE)
#define X86_WORD_REX_BASE (1u << (X86_WORD_BASE + 3))
#define X86_WORD_REX_INDEX (1u << (X86_WORD_INDEX + 3))

/* An entry of the opcode table: flags, and the size of the immediate for each
 * combination of REX.W (1) and an operand-size prefix (2). */
#define X86_OPCODE_MODRM 1u
/* Only /0 and /1 have the immediate. */
#define X86_OPCODE_GROUP3 2u
/* A prefix, an escape, or an opcode without templates. */
#define X86_OPCODE_OTHER 4u
#define X86_OPCODE_IMMEDIATE_SHIFT(size) (4 + 4 * (size))

/* The maps of the opcode table. */
enum {
	X86_MAP_ONE_BYTE,
	X86_MAP_0F,
	X86_MAP_0F38,
	X86_MAP_0F3A,
	X86_MAP_VEX_0F,
	X86_MAP_VEX_0F38,
	X86_MAP_VEX_0F3A,
	X86_MAPS
};

/* Immediate-dependent row on the two primary maps. x86_word_scan
 * checks the decision nodes and leaf guards of all other direct rows. */
#define X86_WORD_PREDICATE_ROOT ((X86_MAP_0F << 8) | 0xc2u)

/* An entry of the ModRM table, and of the SIB table that adds to it. The lower
 * half are fields of the word. The upper half has the bits of a REX prefix that
 * count, in their places, and between them the number of bytes, the size of the
 * displacement, and how far to shift it up and down again to extend its sign,
 * with one place more to get rid of it if there is none. */
#define X86_ADDRESS_LENGTH(entry) ((uint32_t)((entry) >> 32) & 7)
#define X86_ADDRESS_DISP(entry) ((uint32_t)((entry) >> 37) & 7)
#define X86_ADDRESS_SHIFT(entry) ((uint32_t)((entry) >> 44) & 63)
#define X86_ADDRESS_CLEAR(entry) ((uint32_t)((entry) >> 50) & 1)
/* The address is only a displacement, unless REX.X makes an index of it. */
#define X86_ADDRESS_ABSOLUTE ((uint64_t)1 << 52)
/* The entry of the SIB byte completes this one. */
#define X86_ADDRESS_HAS_SIB ((uint64_t)1 << 63)
#define X86_ADDRESS_MAKE(fields, length, disp, rex, flags) \
	((uint64_t)(uint32_t)(fields) | (uint64_t)(rex) << 32 | \
	 (uint64_t)(length) << 32 | (uint64_t)(disp) << 37 | \
	 (uint64_t)((disp) ? 64 - 8 * (disp) : 63) << 44 | \
	 (uint64_t)!(disp) << 50 | (flags))
/* The entry of an instruction without ModRM. */
#define X86_ADDRESS_NONE ((uint64_t)X86_WORD_REX_REGISTERS << 32)

typedef struct x86_word_layout {
	/* The fields of a REX prefix: its lower half, or the same plus 16 if
	 * there is one. */
	uint32_t rex[32];
	uint64_t modrm[256];
	uint32_t opcodes[X86_MAPS * 256];
	/* By the SIB byte and, below it, mod. */
	uint64_t sib[1024];
} x86_word_layout;

/* The entries for what follows the opcode, which is in the lowest bytes. */
static inline uint64_t x86_address(const uint64_t *modrms, const uint64_t *sibs,
				   uint64_t bytes)
{
	const uint64_t first = modrms[bytes & 0xff],
		       second = sibs[bytes >> 6 & 0x3ff];
	return first | (second & (uint64_t)((int64_t)first >> 63));
}

/* Where the parts of an instruction are, counted from its first byte. */
typedef struct x86_word_parts {
	uint64_t word;
	uint64_t address; /* the entries for ModRM and SIB */
	uint32_t root; /* the entry of the opcode table */
	uint32_t opcode_at; /* the last byte of the opcode */
	uint32_t immediate_at, immediate_size;
	uint32_t length;
	uint32_t modrm, sib; /* zero if there is none */
	uint32_t has_sib;
} x86_word_parts;

/* Split what follows the opcode. The lowest byte of the given ones is the last
 * byte of the opcode, and prefixes has the fields that come before it. Code has
 * to have 24 readable bytes. */
#if defined(__GNUC__)
__attribute__((always_inline))
#endif
static inline void x86_split(const uint32_t *opcodes, const uint64_t *modrms,
			     const uint64_t *sibs, const uint8_t *code,
			     uint64_t bytes, uint32_t opcode_at, uint32_t root,
			     uint64_t prefixes, x86_word_parts *parts)
{
	const uint32_t entry = opcodes[root],
		       has_modrm = entry & X86_OPCODE_MODRM;
	const uint32_t modrm = (uint32_t)(bytes >> 8) & 0xff;
	const uint64_t address = has_modrm ?
					 x86_address(modrms, sibs, bytes >> 8) :
					 X86_ADDRESS_NONE;
	const uint32_t rex = X86_WORD_REX_REGISTERS | X86_WORD_REX_BASE |
			     X86_WORD_REX_INDEX;
	parts->root = root;
	parts->address = address;
	parts->opcode_at = opcode_at;
	parts->modrm = has_modrm ? modrm : 0;
	parts->has_sib = (uint32_t)(address >> 63);
	parts->sib = parts->has_sib ? (uint32_t)(bytes >> 16) & 0xff : 0;
	parts->immediate_at = opcode_at + 1 + X86_ADDRESS_LENGTH(address);
	parts->immediate_size =
		entry >> X86_OPCODE_IMMEDIATE_SHIFT(prefixes >> X86_WORD_WIDE &
						    3) &
		15;
	/* The immediate of F6 and F7 goes with two of the eight operations. */
	if ((entry & X86_OPCODE_GROUP3) && (modrm & 0x30))
		parts->immediate_size = 0;
	parts->length = parts->immediate_at + parts->immediate_size;
	parts->word = (uint32_t)address |
		      (prefixes & (address >> 32 | ~(uint64_t)rex)) |
		      (uint64_t)code[parts->immediate_at] << X86_WORD_IMMEDIATE;
}

/* The displacement, extended to 64 bits. */
static inline int64_t x86_displacement(const uint8_t *code,
				       const x86_word_parts *parts)
{
	const uint32_t shift = X86_ADDRESS_SHIFT(parts->address);
	uint64_t raw;
	memcpy(&raw,
	       code + parts->immediate_at - X86_ADDRESS_DISP(parts->address),
	       8);
	return (int64_t)(raw << shift << X86_ADDRESS_CLEAR(parts->address)) >>
	       shift;
}

#endif
