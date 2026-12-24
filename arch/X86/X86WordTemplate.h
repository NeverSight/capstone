/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

/* Compiled output templates for x86 instructions.
 *
 * X86WordFields.h makes a word of fields of an instruction, and tables like
 * those in WordTemplate.h say what to write for it. A row has the same four
 * slots around one number. In front of a memory operand's displacement they
 * are the first operand, the start of the address ("dword ptr fs:[rax") and
 * the index (" + rcx*4"); behind it follow the bracket and the last operand.
 * suite/synctools/x86_templates.cpp writes the tables. */

#ifndef CS_X86_WORD_TEMPLATE_H
#define CS_X86_WORD_TEMPLATE_H

#include <stdbool.h>
#include "../../WordTemplate.h"
#include "X86WordFields.h"

/* Both projections carry the writer shape in the row choice. A row
 * without slots is also short; its number may still be live. */
#define X86_ROW_INDEX 0x1fffu
#define X86_ROW_NO_SLOTS 0x2000u
#define X86_ROW_SHORT 0x4000u

/* Projected primary rows use the high bit for records which can write
 * text directly but need the full reader for detail. Put Mod and Reg in
 * the low five bits: most choices ignore R/M and need at most 32 slots. */
#define X86_ROW_TEXT_ONLY 0x8000u
static inline uint8_t x86_row_key(uint8_t modrm)
{
	return (uint8_t)(modrm >> 3 | modrm << 5);
}

/* NO_SLOTS is meaningful on short rows only. On a non-short VEX
 * choice that combination denotes two registers followed by memory. */
#define X86_VEX_MEMORY_PAIR X86_ROW_NO_SLOTS

/* A projected VEX row with this bit requires an encoded vvvv of 1111. */
#define X86_VEX_ZERO_SECOND 0x8000u

/* The second slot's strings. */
typedef struct x86_word_wide {
	char text[31];
	uint8_t length;
} x86_word_wide;

/* The control word of a row: how it gets its number and writes it. */
#define X86_CONTROL_LEFT(control) ((uint32_t)(control) & 63)
/* The number has 64 bits less these. */
#define X86_CONTROL_NARROW(control) ((uint32_t)((control) >> 8) & 63)
#define X86_CONTROL(left, narrow, flags) \
	((uint64_t)(left) | (uint64_t)(narrow) << 8 | (flags))
/* The number is the displacement, else it is the immediate, if any. */
#define X86_CONTROL_DISP ((uint64_t)1 << 16)
#define X86_CONTROL_IMMEDIATE ((uint64_t)1 << 17)
/* Add the address of the next instruction. */
#define X86_CONTROL_TARGET ((uint64_t)1 << 18)
/* The row, or its detail, takes the outlined code. */
#define X86_CONTROL_SPECIAL ((uint64_t)1 << 19)
#define X86_CONTROL_SPECIAL_DETAIL ((uint64_t)1 << 20)
/* The instruction names a place in memory by an immediate. */
#define X86_CONTROL_OFFSET ((uint64_t)1 << 21)
/* The detail shows the repeat or lock prefix. */
#define X86_CONTROL_REPEAT ((uint64_t)1 << 22)
/* The style of the number: what goes in front of it, whether a zero shows, and
 * in the highest bit whether it has a sign. */
#define X86_CONTROL_STYLE 56
#define X86_STYLE_COMMA 1u /* ", 0x10" */
#define X86_STYLE_SUM 2u /* " + 0x10" or " - 0x10" */
#define X86_STYLE_ZERO 4u
#define X86_STYLE_SIGNED 128u

typedef struct x86_word_row {
	/* Copied as sixteen bytes. */
	char mnemonic[16];
	cs_word_field slot[4];
	/* The word belongs to the row only if it passes this check. */
	uint64_t check_mask;
	uint64_t check_value;
	uint64_t control;
	uint16_t id;
	uint16_t detail;
	uint16_t image; /* first 8-byte unit of the operand image */
	uint16_t more; /* the pieces of a special row's text */
} x86_word_row;

/* A direct non-memory row can end after the second fragment and its
 * optional number. The scan generator verifies the corresponding patches. */
static inline bool x86_short_row(const x86_word_row *row, uint64_t word)
{
	uint64_t last;
	memcpy(&last, row->slot + 2, sizeof(last));
	return !(word & (1u << X86_WORD_MEMORY)) && !last;
}

/* A piece of a special row. The first three select an entry of a table. */
enum {
	X86_PIECE_END,
	X86_PIECE_TEXT,
	X86_PIECE_WIDE,
	X86_PIECE_DISP, /* the displacement of the address */
	X86_PIECE_NUMBER, /* base is an entry of word_controls */
};

typedef struct x86_word_piece {
	cs_word_field value;
	uint32_t kind;
} x86_word_piece;

/* How a patch widens a 32-bit value. */
enum {
	X86_PATCH_PAIR, /* two halves to two 32-bit members */
	X86_PATCH_SIGNED, /* sign-extended to a 64-bit member */
	X86_PATCH_NUMBER, /* the number of an entry of word_controls */
	/* As many values as the mask says to a list of 16-bit registers. */
	X86_PATCH_REGISTERS,
};

/* The image has the members of cs_x86 from sib_base on. */
#define X86_IMAGE_START offsetof(cs_x86, sib_base)

#endif
