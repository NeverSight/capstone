/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include <stdio.h>
#include <string.h>
#include "../../arch/X86/X86ScanAdapter.h"

#define CHECK(condition) \
	do { \
		if (!(condition)) { \
			fprintf(stderr, "line %u: %s\n", __LINE__, \
				#condition); \
			return false; \
		} \
	} while (0)

static bool compare(csh handle, cs_insn *insn, const uint8_t *code, size_t size,
		    size_t capacity)
{
	uint32_t output[66];
	for (size_t i = 0; i < 66; ++i)
		output[i] = UINT32_C(0xdeadbeef);
	const uint64_t start = UINT64_MAX - 7;
	X86ScanBatchResult batch =
		X86_scanBatch(handle, code, size, start, output, capacity);
	const uint8_t *cursor = code;
	size_t left = size, count = 0;
	uint64_t address = start;
	while (count < capacity &&
	       cs_disasm_iter(handle, &cursor, &left, &address, insn)) {
		CHECK(count < batch.count);
		CHECK(output[count] == ((insn->id << 8) | insn->size));
		++count;
	}
	CHECK(batch.count == count && batch.bytes == size - left);
	for (size_t i = count; i < 66; ++i)
		CHECK(output[i] == UINT32_C(0xdeadbeef));
	return true;
}

static bool check_public_ids(csh handle, cs_insn *insn, size_t mode_index)
{
	static const struct {
		uint8_t bytes[5];
		uint8_t size;
		unsigned ids[3];
	} cases[] = {
		{ { 0x90 }, 1, { X86_INS_NOP, X86_INS_NOP, X86_INS_NOP } },
		{ { 0x83, 0xc0, 0x01 },
		  3,
		  { X86_INS_ADD, X86_INS_ADD, X86_INS_ADD } },
		{ { 0x83, 0xe8, 0x01 },
		  3,
		  { X86_INS_SUB, X86_INS_SUB, X86_INS_SUB } },
		{ { 0x83, 0xf8, 0x01 },
		  3,
		  { X86_INS_CMP, X86_INS_CMP, X86_INS_CMP } },
		{ { 0xf7, 0xd8 }, 2, { X86_INS_NEG, X86_INS_NEG, X86_INS_NEG } },
		{ { 0xff, 0xe0 }, 2, { X86_INS_JMP, X86_INS_JMP, X86_INS_JMP } },
		{ { 0x0f, 0x45, 0xc1 },
		  3,
		  { X86_INS_CMOVNE, X86_INS_CMOVNE, X86_INS_CMOVNE } },
		{ { 0x66, 0x67, 0x8b, 0x40, 0x7f },
		  5,
		  { X86_INS_MOV, X86_INS_MOV, X86_INS_MOV } },
		{ { 0xe3, 0x00 },
		  2,
		  { X86_INS_JCXZ, X86_INS_JECXZ, X86_INS_JRCXZ } },
		{ { 0xfe, 0xf8 },
		  2,
		  { X86_INS_INVALID, X86_INS_INVALID, X86_INS_INVALID } },
		{ { 0x6b, 0xc0, 0x7f },
		  3,
		  { X86_INS_IMUL, X86_INS_IMUL, X86_INS_IMUL } },
#ifndef CAPSTONE_X86_REDUCE
		{ { 0x0f, 0x10, 0xc1 },
		  3,
		  { X86_INS_MOVUPS, X86_INS_MOVUPS, X86_INS_MOVUPS } },
		{ { 0x0f, 0x11, 0x01 },
		  3,
		  { X86_INS_MOVUPS, X86_INS_MOVUPS, X86_INS_MOVUPS } },
		{ { 0x0f, 0x57, 0xc0 },
		  3,
		  { X86_INS_XORPS, X86_INS_XORPS, X86_INS_XORPS } },
		{ { 0x0f, 0x6f, 0xc1 },
		  3,
		  { X86_INS_MOVQ, X86_INS_MOVQ, X86_INS_MOVQ } },
		/* MOVNTPS requires memory, even though the ModR/M byte is complete. */
		{ { 0x0f, 0x2b, 0xc1 },
		  3,
		  { X86_INS_INVALID, X86_INS_INVALID, X86_INS_INVALID } },
#endif
		/* Source-owned refinements take precedence over generated terminals. */
		{ { 0xf3, 0x0f, 0x01, 0xff },
		  4,
		  { X86_INS_INVALID, X86_INS_INVALID, X86_INS_PSMASH } },
		{ { 0xf2, 0x0f, 0x01, 0xff },
		  4,
		  { X86_INS_PVALIDATE, X86_INS_PVALIDATE, X86_INS_PVALIDATE } },
		{ { 0xf3, 0x0f, 0x01, 0xfe },
		  4,
		  { X86_INS_INVALID, X86_INS_INVALID, X86_INS_RMPADJUST } },
		{ { 0xf2, 0x0f, 0x01, 0xfe },
		  4,
		  { X86_INS_INVALID, X86_INS_INVALID, X86_INS_RMPUPDATE } },
		{ { 0xf3, 0x0f, 0x01, 0xfd },
		  4,
		  { X86_INS_INVALID, X86_INS_INVALID, X86_INS_RMPQUERY } },
		{ { 0xf2, 0x0f, 0x01, 0xfd },
		  4,
		  { X86_INS_INVALID, X86_INS_INVALID, X86_INS_RMPREAD } },
		{ { 0xf2, 0x0f, 0x01, 0xfc },
		  4,
		  { X86_INS_INVALID, X86_INS_INVALID, X86_INS_RMPOPT } },
		{ { 0xf3, 0x0f, 0x01, 0xfc },
		  4,
		  { X86_INS_INVALID, X86_INS_INVALID, X86_INS_RMPCHKD } },
		{ { 0xf2, 0x0f, 0x01, 0xd9 },
		  4,
		  { X86_INS_VMGEXIT, X86_INS_VMGEXIT, X86_INS_VMGEXIT } },
		{ { 0xf3, 0x0f, 0x01, 0xd9 },
		  4,
		  { X86_INS_VMGEXIT, X86_INS_VMGEXIT, X86_INS_VMGEXIT } },
		{ { 0xf2, 0x0f, 0x01, 0xca },
		  4,
		  { X86_INS_INVALID, X86_INS_INVALID, X86_INS_ERETS } },
		{ { 0xf3, 0x0f, 0x01, 0xca },
		  4,
		  { X86_INS_INVALID, X86_INS_INVALID, X86_INS_ERETU } },
		{ { 0xf3, 0x0f, 0x01, 0xec },
		  4,
		  { X86_INS_INVALID, X86_INS_INVALID, X86_INS_UIRET } },
		{ { 0x0f, 0x01, 0xc6 },
		  3,
		  { X86_INS_WRMSRNS, X86_INS_WRMSRNS, X86_INS_WRMSRNS } },
		{ { 0x67, 0x0f, 0x01, 0xc6 },
		  4,
		  { X86_INS_WRMSRNS, X86_INS_WRMSRNS, X86_INS_WRMSRNS } },
		{ { 0x66, 0x0f, 0x01, 0xc6 },
		  4,
		  { X86_INS_INVALID, X86_INS_INVALID, X86_INS_INVALID } },
		{ { 0x0f, 0x01, 0xfe },
		  3,
		  { X86_INS_INVALID, X86_INS_INVLPGB, X86_INS_INVLPGB } },
		{ { 0x0f, 0x01, 0xff },
		  3,
		  { X86_INS_TLBSYNC, X86_INS_TLBSYNC, X86_INS_TLBSYNC } },
	};
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
		const unsigned id = cases[i].ids[mode_index];
		uint32_t output = UINT32_C(0xdeadbeef);
		X86ScanBatchResult batch = X86_scanBatch(
			handle, cases[i].bytes, cases[i].size, 0, &output, 1);
		CHECK(batch.count == (id != X86_INS_INVALID));
		CHECK(batch.bytes == (id ? cases[i].size : 0));
		CHECK(output ==
		      (id ? (id << 8) | cases[i].size : UINT32_C(0xdeadbeef)));
		const uint8_t *cursor = cases[i].bytes;
		size_t size = cases[i].size;
		uint64_t address = 0;
		CHECK(cs_disasm_iter(handle, &cursor, &size, &address, insn) ==
		      (id != X86_INS_INVALID));
		if (id)
			CHECK(insn->id == id && insn->size == cases[i].size);
		cs_insn *array = NULL;
		CHECK(cs_disasm(handle, cases[i].bytes, cases[i].size, 0, 1,
				&array) == (id != X86_INS_INVALID));
		if (id) {
			CHECK(array[0].id == id &&
			      array[0].size == cases[i].size);
			cs_free(array, 1);
		}
	}
	return true;
}

/* A full scan window can use the primary plan. Give the same reader
 * a short window to check the length, public ID and cursor independently. */
static bool check_primary_windows(csh handle, cs_insn *insn, bool wide)
{
	static const uint8_t forms[][4] = {
		{ 0x90 },
		{ 0x98 },
		{ 0xb8 },
		{ 0x89, 0xc1 },
		{ 0x8b, 0x84, 0x24 },
		{ 0xff, 0xd0 },
		{ 0x0f, 0x45, 0xc1 },
		{ 0x0f, 0x85 },
		{ 0x0f, 0xb6, 0x04, 0x25 },
		{ 0x0f, 0x1f, 0x84, 0x24 },
		{ 0x0f, 0x1a, 0x00 },
		{ 0x0f, 0x1b, 0x00 },
	};
	for (unsigned bank = 0; bank <= (wide ? 16 : 0); ++bank) {
		for (size_t i = 0; i < sizeof(forms) / sizeof(forms[0]); ++i) {
			uint8_t bytes[32] = { 0 };
			if (bank)
				bytes[0] = (uint8_t)(0x3f + bank);
			memcpy(bytes + !!bank, forms[i], sizeof(forms[i]));
			const uint8_t *p = bytes;
			size_t left = 15;
			uint64_t ip = UINT64_MAX - 3;
			const bool ok =
				cs_disasm_iter(handle, &p, &left, &ip, insn);
			const unsigned id = ok ? insn->id : 0;
			const size_t n = 15 - left;
			p = bytes;
			left = sizeof(bytes);
			ip = UINT64_MAX - 3;
			CHECK(cs_disasm_iter(handle, &p, &left, &ip, insn) ==
			      ok);
			CHECK(p == bytes + n && left == sizeof(bytes) - n &&
			      ip == UINT64_MAX - 3 + n);
			CHECK(!ok || (insn->id == id && insn->size == n &&
				      !memcmp(insn->bytes, bytes, n)));
		}
	}
	return true;
}

static bool check_mixed_modes(void)
{
	const cs_mode modes[] = { CS_MODE_16 | CS_MODE_64,
				  CS_MODE_32 | CS_MODE_64,
				  CS_MODE_16 | CS_MODE_32 | CS_MODE_64 };
	const uint8_t code[] = { 0x48, 0x0f, 0x01, 0xc6 };
	for (size_t m = 0; m < sizeof(modes) / sizeof(modes[0]); ++m) {
		csh handle = 0;
		CHECK(cs_open(CS_ARCH_X86, CS_MODE_64, &handle) == CS_ERR_OK);
		CHECK(cs_option(handle, CS_OPT_TEXT, CS_OPT_OFF) == CS_ERR_OK);
		CHECK(cs_option(handle, CS_OPT_MODE, modes[m]) == CS_ERR_OK);
		uint32_t output = 0;
		X86ScanBatchResult batch = X86_scanBatch(
			handle, code, sizeof(code), 0, &output, 1);
		CHECK(batch.count == 1 && batch.bytes == sizeof(code));
		CHECK(output == ((X86_INS_WRMSRNS << 8) | sizeof(code)));
		cs_insn *insn = cs_malloc(handle);
		CHECK(insn && compare(handle, insn, code, sizeof(code), 1));
		cs_free(insn, 1);
		cs_close(&handle);
	}
	return true;
}

static bool check(void)
{
	static const uint8_t code[] = {
		0x90, 0xc3, 0x66, 0x48, 0xd9, 0x30, 0x48, 0x83, 0x44, 0x24,
		0x7f, 0x01, 0x0f, 0x1a, 0x00, 0xc4, 0xe2, 0x79, 0x98, 0xc1,
		0xc5, 0xf8, 0xc2, 0xc1, 0x03, 0xc8, 0x34, 0x12, 0x08, 0xfe,
		0xf8, 0x0f, 0x38, 0xfc, 0x00, 0xc4, 0xe2, 0x79, 0xe0, 0x00,
		0x62, 0xf1, 0x7c, 0x48, 0x28, 0x00, 0xf0, 0x90, 0x90,
		/* Repeated size/segment prefixes and REX.B's XCHG repair. */
		0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x49, 0x90, 0x48, 0x66, 0x90, 0x65, 0x66, 0x67, 0x8b,
		0x44, 0x24, 0x08,
		/* Address-size-dependent MOFFS and generic relative-size repairs. */
		0x66, 0x67, 0xa1, 0x34, 0x12, 0x00, 0x00, 0x66, 0x48, 0xa3,
		0x34, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x66, 0xe8,
		0x00, 0x00, 0x00, 0x00, 0x66, 0x48, 0xc3
	};
	const cs_mode modes[] = { CS_MODE_16, CS_MODE_32, CS_MODE_64 };
	const size_t capacities[] = { 0, 1, 2, 3, 16, 64 };
	uint32_t state = UINT32_C(0x9e3779b9);
	for (size_t m = 0; m < 3; ++m) {
		csh handle = 0;
		CHECK(cs_open(CS_ARCH_X86, modes[m], &handle) == CS_ERR_OK);
		CHECK(cs_option(handle, CS_OPT_TEXT, CS_OPT_OFF) == CS_ERR_OK);
		cs_insn *insn = cs_malloc(handle);
		CHECK(insn);
		CHECK(check_public_ids(handle, insn, m));
		if (modes[m] != CS_MODE_16)
			CHECK(check_primary_windows(handle, insn,
						    modes[m] == CS_MODE_64));
		for (size_t offset = 0; offset < sizeof(code); ++offset)
			for (size_t size = 0; size <= sizeof(code) - offset;
			     ++size)
				for (size_t c = 0; c < 6; ++c)
					CHECK(compare(handle, insn,
						      code + offset, size,
						      capacities[c]));
		for (size_t i = 0; i < 20000; ++i) {
			uint8_t bytes[32];
			for (size_t j = 0; j < sizeof(bytes); ++j) {
				state ^= state << 13;
				state ^= state >> 17;
				state ^= state << 5;
				bytes[j] = (uint8_t)state;
			}
			CHECK(compare(handle, insn, bytes,
				      i % sizeof(bytes) + 1,
				      capacities[i % 6]));
		}
		uint32_t output = UINT32_C(0xdeadbeef);
		const cs_opt_type options[] = { CS_OPT_TEXT, CS_OPT_DETAIL,
						CS_OPT_SKIPDATA };
		for (size_t i = 0; i < 3; ++i) {
			CHECK(cs_option(handle, options[i], CS_OPT_ON) ==
			      CS_ERR_OK);
			X86ScanBatchResult batch = X86_scanBatch(
				handle, code, sizeof(code), 0, &output, 1);
			CHECK(!batch.count && !batch.bytes &&
			      output == UINT32_C(0xdeadbeef));
			CHECK(cs_option(handle, options[i], CS_OPT_OFF) ==
			      CS_ERR_OK);
		}
		CHECK(!X86_scanBatch(0, code, sizeof(code), 0, &output, 1)
			       .count);
		CHECK(!X86_scanBatch(handle, NULL, 1, 0, &output, 1).count);
		CHECK(!X86_scanBatch(handle, code, 1, 0, NULL, 1).count);
		CHECK(compare(handle, insn, code, sizeof(code), 64));
		cs_free(insn, 1);
		cs_close(&handle);
	}
	if (cs_support(CS_ARCH_ARM)) {
		csh handle;
		uint32_t output = UINT32_C(0xdeadbeef);
		CHECK(cs_open(CS_ARCH_ARM, CS_MODE_ARM, &handle) == CS_ERR_OK);
		CHECK(cs_option(handle, CS_OPT_TEXT, CS_OPT_OFF) == CS_ERR_OK);
		X86ScanBatchResult batch = X86_scanBatch(
			handle, code, sizeof(code), 0, &output, 1);
		CHECK(!batch.count && !batch.bytes &&
		      output == UINT32_C(0xdeadbeef));
		cs_close(&handle);
	}
	return true;
}

static bool check_pe32_sse_prefix(void)
{
	static const struct {
		uint8_t bytes[9];
		uint8_t size;
		unsigned id;
	} cases[] = {
		{ { 0x66, 0x0f, 0xfd, 0xc1 }, 4, X86_INS_PADDW },
		{ { 0x66, 0x0f, 0x73, 0xf8, 0x80 }, 5, X86_INS_PSLLDQ },
		{ { 0x66, 0x0f, 0x6f, 0x04, 0x25, 0, 0, 0, 0x80 },
		  9, X86_INS_MOVDQA },
		{ { 0xf2, 0x0f, 0x10, 0x45, 0xff }, 5, X86_INS_MOVSD },
		{ { 0xf3, 0x0f, 0x2a, 0xc2 }, 4, X86_INS_CVTSI2SS },
	};
	csh handle;
	CHECK(cs_open(CS_ARCH_X86, CS_MODE_32, &handle) == CS_ERR_OK);
	CHECK(cs_option(handle, CS_OPT_TEXT, CS_OPT_OFF) == CS_ERR_OK);
	cs_insn *insn = cs_malloc(handle);
	CHECK(insn);
	/* The reduced decoder omits these SSE forms. Even complete bytes
	 * must leave its cursor unchanged. */
	const bool sse = !cs_support(CS_SUPPORT_X86_REDUCE);
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
		for (size_t n = 0; n <= cases[i].size; ++n) {
			const uint8_t *cursor = cases[i].bytes;
			size_t left = n;
			const uint64_t start = UINT64_C(0xfffffffd);
			uint64_t address = start;
			const bool full = sse && n == cases[i].size;
			CHECK(cs_disasm_iter(handle, &cursor, &left, &address,
					     insn) == full);
			if (full) {
				CHECK(insn->id == cases[i].id && insn->size == n);
				CHECK(cursor == cases[i].bytes + n &&
				      address == start + n && left == 0);
				CHECK(memcmp(insn->bytes, cases[i].bytes, n) == 0);
			} else {
				CHECK(cursor == cases[i].bytes && address == start &&
				      left == n);
			}
		}
	}
	cs_free(insn, 1);
	cs_close(&handle);
	return true;
}

static size_t CAPSTONE_API skip_group(const uint8_t *code, size_t size,
				      size_t offset, void *data)
{
	++*(unsigned *)data;
	return !offset && size == 2 && code[0] == 0xff ? 2 : 0;
}

static bool check_amd64_group_miss(void)
{
	static const uint8_t code[] = { 0xff, 0xff };
	csh handle;
	CHECK(cs_open(CS_ARCH_X86, CS_MODE_64, &handle) == CS_ERR_OK);
	CHECK(cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) == CS_ERR_OK);
	cs_insn *insn = cs_malloc(handle);
	CHECK(insn && insn->detail);
	cs_detail *detail = insn->detail;
	CHECK(cs_option(handle, CS_OPT_DETAIL, CS_OPT_OFF) == CS_ERR_OK);
	CHECK(cs_option(handle, CS_OPT_TEXT, CS_OPT_OFF) == CS_ERR_OK);
	const uint8_t *p = code;
	size_t left = sizeof(code);
	uint64_t ip = UINT64_MAX;
	insn->id = X86_INS_NOP;
	insn->size = 1;
	CHECK(!cs_disasm_iter(handle, &p, &left, &ip, insn));
	CHECK(cs_errno(handle) == CS_ERR_OK && p == code && left == 2 &&
	      ip == UINT64_MAX && insn->address == ip &&
	      insn->detail == detail);
	CHECK(insn->id == X86_INS_NOP && insn->size == 1);

	unsigned calls = 0;
	cs_opt_skipdata setup = { ".byte", skip_group, &calls };
	CHECK(cs_option(handle, CS_OPT_SKIPDATA_SETUP, (size_t)&setup) ==
	      CS_ERR_OK);
	CHECK(cs_option(handle, CS_OPT_SKIPDATA, CS_OPT_ON) == CS_ERR_OK);
	CHECK(cs_disasm_iter(handle, &p, &left, &ip, insn));
	CHECK(calls == 1 && p == code + 2 && !left && ip == 1);
	CHECK(insn->size == 2 && !insn->id && insn->address == UINT64_MAX &&
	      insn->detail == detail && !memcmp(insn->bytes, code, 2));
	cs_free(insn, 1);
	cs_close(&handle);
	return true;
}

static bool check_amd64_scan(void)
{
	if (cs_support(CS_SUPPORT_X86_REDUCE))
		return true;
	static const struct {
		uint8_t bytes[11];
		uint8_t size;
		unsigned id;
	} cases[] = {
		{ { 0x90 }, 1, X86_INS_NOP },
		{ { 0xb8, 0x0f, 0, 0, 0 }, 5, X86_INS_MOV },
		{ { 0x47, 0xbf, 1, 2, 3, 4 }, 6, X86_INS_MOV },
		{ { 0x48, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8 }, 10, X86_INS_MOVABS },
		{ { 0x4f, 0xbf, 1, 2, 3, 4, 5, 6, 7, 8 }, 10, X86_INS_MOVABS },
		{ { 0x0f, 0xaf, 0xc1 }, 3, X86_INS_IMUL },
		{ { 0x4c, 0x0f, 0xaf, 0x84, 0x24, 1, 2, 3, 4 },
		  9,
		  X86_INS_IMUL },
		{ { 0xfe, 0x04, 0x25, 1, 2, 3, 4 }, 7, X86_INS_INC },
		{ { 0xff, 0x94, 0x25, 1, 2, 3, 4 }, 7, X86_INS_CALL },
		{ { 0xfe, 0xd0 }, 2, X86_INS_INVALID },
		{ { 0xff, 0xd8 }, 2, X86_INS_INVALID },
		{ { 0xff, 0xff }, 2, X86_INS_INVALID },
		{ { 0xc5, 0xf8, 0x90, 0xf1 }, 4, X86_INS_KMOVW },
		{ { 0xc5, 0xf9, 0x90, 0xef }, 4, X86_INS_KMOVB },
		{ { 0xc5, 0xf8, 0x92, 0xd3 }, 4, X86_INS_KMOVW },
		{ { 0xc5, 0xf9, 0x92, 0xd3 }, 4, X86_INS_KMOVB },
		{ { 0xc5, 0x78, 0x90, 0xf1 }, 4, X86_INS_INVALID },
		{ { 0xc5, 0xf4, 0x90, 0xca }, 4, X86_INS_INVALID },
		{ { 0xc5, 0xfc, 0x90, 0xca }, 4, X86_INS_INVALID },
		{ { 0xc5, 0xf8, 0x92, 0x03 }, 4, X86_INS_INVALID },
		{ { 0xc5, 0xf9, 0x90, 0x8c, 0x24, 0xf0, 0xff, 0xff, 0xff },
		  9,
		  X86_INS_KMOVB },
		{ { 0xc4, 0xc1, 0x79, 0x92, 0xd6 }, 5, X86_INS_KMOVB },
		{ { 0x66, 0x90 }, 2, X86_INS_NOP },
		{ { 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0 },
		  10,
		  X86_INS_NOP },
		{ { 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0 },
		  11,
		  X86_INS_NOP },
		{ { 0xf3, 0x0f, 0x1e, 0xfa }, 4, X86_INS_ENDBR64 },
		{ { 0xf3, 0x0f, 0x1e, 0xfb }, 4, X86_INS_ENDBR32 },
		{ { 0x62, 0xf2, 0x9d, 0x48, 0x7f, 0xc8 }, 6, X86_INS_VPERMT2PD },
		{ { 0x62, 0xf2, 0x1d, 0x40, 0x7f, 0xf8 }, 6, X86_INS_VPERMT2PS },
		{ { 0x62, 0xf1, 0x74, 0x48, 0xc6, 0xce, 0xee },
		  7,
		  X86_INS_VSHUFPS },
		{ { 0x62, 0x31, 0x54, 0x42, 0xc6, 0xcc, 0x4e },
		  7,
		  X86_INS_VSHUFPS },
		{ { 0x62, 0xf2, 0x75, 0x48, 0xa6, 0x24, 0x0e },
		  7,
		  X86_INS_VFMADDSUB213PS },
		{ { 0x62, 0xf2, 0xf5, 0x48, 0xa7, 0x28 },
		  6,
		  X86_INS_VFMSUBADD213PD },
		{ { 0x62, 0xf2, 0x7d, 0x58, 0xb8, 0x04, 0xda },
		  7,
		  X86_INS_VFMADD231PS },
		{ { 0xc5, 0xf8, 0x91, 0x8c, 0x24, 1, 2, 3, 4 },
		  9,
		  X86_INS_KMOVW },
		{ { 0x62, 0xf2, 0xfd, 0x48, 0x19, 0x44, 0x8b, 0x80 },
		  8,
		  X86_INS_VBROADCASTSD },
		{ { 0x62, 0xf3, 0x7d, 0x48, 0x19, 0xc2, 1 },
		  7,
		  X86_INS_VEXTRACTF32X4 },
		{ { 0x62, 0xf1, 0xff, 0x48, 0x12, 0x44, 0x8b, 0xff },
		  8,
		  X86_INS_VMOVDDUP },
		{ { 0x62, 0xf1, 0x7e, 0x28, 0x12, 0x43, 0x7f },
		  7,
		  X86_INS_VMOVSLDUP },
		{ { 0x62, 0xf1, 0x7e, 0x48, 0x16, 0x43, 0x81 },
		  7,
		  X86_INS_VMOVSHDUP },
		{ { 0x62, 0xf2, 0x75, 0x48, 0xb8, 0xc2 },
		  6,
		  X86_INS_VFMADD231PS },
		{ { 0x62, 0xf2, 0xfd, 0x48, 0xbc, 0x44, 0x8b, 0x80 },
		  8,
		  X86_INS_VFNMADD231PD },
		{ { 0x62, 0xf2, 0x7d, 0x48, 0x98, 0x84, 0x8b, 1, 2, 3, 4 },
		  11,
		  X86_INS_VFMADD132PS },
		{ { 0x62, 0xf2, 0x7d, 0xc9, 0xb8, 0xc1 },
		  6,
		  X86_INS_VFMADD231PS },
		{ { 0x62, 0xf2, 0x7d, 0x48, 0xff, 0xc1 }, 6, X86_INS_INVALID },
	};
	csh handle;
	CHECK(cs_open(CS_ARCH_X86, CS_MODE_64, &handle) == CS_ERR_OK);
	CHECK(cs_option(handle, CS_OPT_TEXT, CS_OPT_OFF) == CS_ERR_OK);
	cs_insn *insn = cs_malloc(handle);
	CHECK(insn);
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
		/* Also exercise the full read window. A reused record keeps
		 * its old suffix, even when the next input byte is readable. */
		uint8_t window[32];
		memset(window, 0xcc, sizeof(window));
		memcpy(window, cases[i].bytes, cases[i].size);
		for (size_t n = 0; n <= cases[i].size + 1u; ++n) {
			const uint8_t *cursor = window;
			const size_t available =
				n > cases[i].size ? sizeof(window) : n;
			size_t left = available;
			memset(insn->bytes, 0xa5, sizeof(insn->bytes));
			const uint64_t start = UINT64_MAX - 3;
			uint64_t address = start;
			const bool ok = available >= cases[i].size &&
					cases[i].id != X86_INS_INVALID;
			CHECK(cs_disasm_iter(handle, &cursor, &left, &address,
					     insn) == ok);
			const size_t consumed = ok ? cases[i].size : 0;
			CHECK(cursor == window + consumed &&
			      left == available - consumed &&
			      address == start + consumed);
			if (ok) {
				CHECK(insn->id == cases[i].id &&
				      insn->size == consumed);
				CHECK(!memcmp(insn->bytes, window, consumed));
				for (size_t j = consumed;
				     j < sizeof(insn->bytes); ++j)
					CHECK(insn->bytes[j] == 0xa5);
			}
		}
	}
	cs_free(insn, 1);
	cs_close(&handle);
	return true;
}

int main(void)
{
	return (check() && check_mixed_modes() && check_pe32_sse_prefix() &&
		check_amd64_scan() && check_amd64_group_miss()) ?
		       0 :
		       1;
}
