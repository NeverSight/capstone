/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

/* Shared representation for the x86 word decoder and its generator.
 * Each instruction is split into fields of a word; a tree selects a row
 * describing its text, public ID and detail patches. */

#ifndef CS_WORD_TEMPLATE_H
#define CS_WORD_TEMPLATE_H

#include <stdint.h>

/* All tables of an instruction set are members of one structure, which takes
 * one register. A row and a detail record each take one cache line. */
#if defined(__GNUC__)
#define CS_WORD_PAGE __attribute__((aligned(64)))
#elif defined(_MSC_VER)
#define CS_WORD_PAGE __declspec(align(64))
#else
#define CS_WORD_PAGE
#endif

/* A field of the word that selects an entry of a shared table. */
typedef struct cs_word_field {
	uint16_t base;
	uint8_t shift;
	uint8_t mask;
} cs_word_field;

/* A piece of operand text. The bytes after the text are zero. */
typedef struct cs_word_text {
	char text[15];
	uint8_t length;
} cs_word_text;

/* One step of the decision tree: it reads the entry at base plus a field. An
 * entry with CS_WORD_NODE set names the next node; any other entry is a row,
 * or an instruction ID in the tree that serves CS_OPT_TEXT off. The first
 * level is a table of nodes that the top bits of the word select. */
#define CS_WORD_NODE 0x8000

typedef uint64_t cs_word_node;
#define CS_WORD_NODE_AT(base, mask, shift) \
	((uint64_t)(base) << 32 | (uint32_t)(mask) << 16 | (shift))
#define CS_WORD_NODE_BASE(node) ((uint32_t)((node) >> 32))
#define CS_WORD_NODE_MASK(node) ((uint32_t)(node) >> 16)
#define CS_WORD_NODE_SHIFT(node) ((uint32_t)(node) & 63)

/* A 32-bit member of cs_detail. The slot's field selects the value. */
typedef struct cs_word_patch {
	uint16_t base;
	uint16_t offset;
} cs_word_patch;

/* Every record copies this many operands. Most instructions have no more. */
#define CS_WORD_COPIED_OPERANDS 3

typedef struct cs_word_detail {
	cs_word_patch value[4];
	/* Inline register and group lists. Longer lists use extra patches. */
	uint16_t regs_read[4];
	uint8_t regs_read_count;
	uint8_t gap;
	uint16_t regs_write[4];
	uint16_t number; /* where the number goes as 64 bits */
	uint16_t number32; /* and as 32 bits */
	uint16_t more; /* further patches */
	uint8_t regs_write_count;
	uint8_t groups[7];
	uint8_t groups_count;
	uint8_t writeback;
	/* For special records. */
	uint8_t op_count; /* operands in the image */
	uint8_t more_count;
	uint8_t list; /* the operands of a register list follow the others */
	uint8_t unused[11];
} cs_word_detail;

typedef struct cs_word_more_patch {
	cs_word_field value;
	uint16_t offset;
	uint16_t kind;
} cs_word_more_patch;

#endif
