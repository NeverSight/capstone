/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include <capstone/capstone.h>

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

typedef struct prefix_case {
	cs_mode mode;
	const char *name;
	uint8_t code[16];
	size_t size;
	/* The decoded text, or NULL when the encoding is #UD. */
	const char *text;
	/* These generated opcodes are omitted by the reduced tables. */
	bool full_only;
} prefix_case;

static bool check_case(const prefix_case *test)
{
	cs_insn *insn = NULL;
	csh handle;
	size_t count;
	char actual[sizeof(insn->mnemonic) + sizeof(insn->op_str)] = "";
	bool ok;
	const bool unsupported = test->full_only &&
				 cs_support(CS_SUPPORT_X86_REDUCE);

	if (cs_open(CS_ARCH_X86, test->mode, &handle) != CS_ERR_OK)
		return false;
	count = cs_disasm(handle, test->code, test->size, 0x1000, 1, &insn);
	if (count == 1)
		snprintf(actual, sizeof(actual), "%s %s", insn->mnemonic,
			 insn->op_str);
	ok = test->text && !unsupported ?
		     count == 1 && insn->size == test->size &&
			     (cs_support(CS_SUPPORT_DIET) ?
				      !insn->mnemonic[0] && !insn->op_str[0] :
				      strcmp(actual, test->text) == 0) :
		     count == 0;
	cs_insn *iter = cs_malloc(handle);
	const uint8_t *cursor = test->code;
	size_t remaining = test->size;
	uint64_t address = 0x1000;
	if (iter) {
		const bool decoded = cs_disasm_iter(handle, &cursor, &remaining,
						    &address, iter);
		const size_t consumed = count ? insn->size : 0;
		ok = ok && decoded == (count == 1) &&
		     cursor == test->code + consumed &&
		     remaining == test->size - consumed &&
		     address == 0x1000 + consumed &&
		     (!decoded || (iter->id == insn->id &&
				   strcmp(iter->mnemonic, insn->mnemonic) == 0 &&
				   strcmp(iter->op_str, insn->op_str) == 0));
		cs_free(iter, 1);
	} else {
		ok = false;
	}
	if (!ok)
		fprintf(stderr, "%s: decoded as \"%s\", expected %s\n",
			test->name, actual,
			unsupported ? "rejection by reduced decoder" :
				      (test->text ? test->text : "#UD"));
	cs_free(insn, count);
	cs_close(&handle);
	return ok;
}

int main(void)
{
	/* A 66, F2, F3 or LOCK prefix anywhere before a VEX or EVEX prefix, or
	 * a REX prefix right before it, makes the instruction #UD, as in XED.
	 * A segment or address-size prefix does not, and neither does a REX
	 * prefix that a later prefix makes ineffective. */
	static const prefix_case cases[] = {
		{ CS_MODE_64, "vex blend fourth register",
		  { 0xc4, 0xe3, 0x65, 0x4b, 0xd8, 0xaf }, 6,
		  "vblendvpd ymm3, ymm3, ymm0, ymm10", true },
		/* A two-byte VEX prefix selects map 0F. Following bytes cannot
		 * turn it into the map-0F3A RORX encoding. */
		{ CS_MODE_64, "vex2 register map", { 0xc5, 0x03, 0x7b, 0xf0, 0xc0, 0x00 },
		  6, NULL },
		{ CS_MODE_64, "vex3 rorx", { 0xc4, 0xe3, 0x7b, 0xf0, 0xc0, 0x00 },
		  6, "rorx eax, eax, 0" },
		/* Unlike HLE on BT/BTS/BTR/BTC, F3 selects these opcodes while
		 * 66 continues to select their 16-bit operands. */
		{ CS_MODE_64,
		  "16-bit tzcnt",
		  { 0xf3, 0x66, 0x0f, 0xbc, 0xcf },
		  5,
		  "tzcnt cx, di" },
		{ CS_MODE_64,
		  "16-bit lzcnt",
		  { 0xf3, 0x66, 0x0f, 0xbd, 0xcf },
		  5,
		  "lzcnt cx, di" },
		{ CS_MODE_64,
		  "16-bit popcnt",
		  { 0xf3, 0x66, 0x0f, 0xb8, 0xcf },
		  5,
		  "popcnt cx, di",
		  true },
		{ CS_MODE_64,
		  "lock bt",
		  { 0xf3, 0xf0, 0x66, 0x0f, 0xba, 0x27, 1 },
		  7,
		  NULL },
		{ CS_MODE_64,
		  "lock btc register",
		  { 0xf3, 0xf0, 0x66, 0x0f, 0xbb, 0xcf },
		  6,
		  NULL },
		{ CS_MODE_64,
		  "vex2",
		  { 0xc5, 0xf8, 0x77 },
		  3,
		  "vzeroupper ",
		  true },
		{ CS_MODE_64, "66 vex2", { 0x66, 0xc5, 0xf8, 0x77 }, 4, NULL },
		{ CS_MODE_64, "f2 vex2", { 0xf2, 0xc5, 0xf8, 0x77 }, 4, NULL },
		{ CS_MODE_64, "f3 vex2", { 0xf3, 0xc5, 0xf8, 0x77 }, 4, NULL },
		{ CS_MODE_64, "rex vex2", { 0x48, 0xc5, 0xf8, 0x77 }, 4, NULL },
		{ CS_MODE_64,
		  "cs rex vex2",
		  { 0x2e, 0x48, 0xc5, 0xf8, 0x77 },
		  5,
		  NULL },
		{ CS_MODE_64,
		  "66 cs vex3",
		  { 0x66, 0x2e, 0xc4, 0xe1, 0x74, 0x58, 0xc2 },
		  7,
		  NULL },
		{ CS_MODE_64,
		  "vex3 map1",
		  { 0xc4, 0xe1, 0x74, 0x58, 0xc2 },
		  5,
		  "vaddps ymm0, ymm1, ymm2",
		  true },
		{ CS_MODE_32,
		  "32-bit vex3 map1",
		  { 0xc4, 0xe1, 0x74, 0x58, 0xc2 },
		  5,
		  "vaddps ymm0, ymm1, ymm2",
		  true },
		{ CS_MODE_16,
		  "16-bit vex3 map1",
		  { 0xc4, 0xe1, 0x74, 0x58, 0xc2 },
		  5,
		  "vaddps ymm0, ymm1, ymm2",
		  true },
		{ CS_MODE_64,
		  "f2 vex3 map1",
		  { 0xf2, 0xc4, 0xe1, 0x74, 0x58, 0xc2 },
		  6,
		  NULL },
		{ CS_MODE_64,
		  "f3 vex3 map1",
		  { 0xf3, 0xc4, 0xe1, 0x74, 0x58, 0xc2 },
		  6,
		  NULL },
		{ CS_MODE_64,
		  "lock vex3 map1",
		  { 0xf0, 0xc4, 0xe1, 0x74, 0x58, 0xc2 },
		  6,
		  NULL },
		{ CS_MODE_64,
		  "rex vex3 map1",
		  { 0x48, 0xc4, 0xe1, 0x74, 0x58, 0xc2 },
		  6,
		  NULL },
		{ CS_MODE_64,
		  "rex cs vex3 map1",
		  { 0x48, 0x2e, 0xc4, 0xe1, 0x74, 0x58, 0xc2 },
		  7,
		  "vaddps ymm0, ymm1, ymm2",
		  true },
		{ CS_MODE_64,
		  "addr32 vex3 map1",
		  { 0x67, 0xc4, 0xe1, 0x74, 0x58, 0xc2 },
		  6,
		  "vaddps ymm0, ymm1, ymm2",
		  true },
		{ CS_MODE_64,
		  "15-byte vex3 map1",
		  { 0x2e, 0x2e, 0x2e, 0x2e, 0x2e, 0x2e, 0x2e, 0x2e, 0x2e, 0x2e,
		    0xc4, 0xe1, 0x74, 0x58, 0xc2 },
		  15,
		  "vaddps ymm0, ymm1, ymm2",
		  true },
		{ CS_MODE_64,
		  "16-byte vex3 map1",
		  { 0x2e, 0x2e, 0x2e, 0x2e, 0x2e, 0x2e, 0x2e, 0x2e, 0x2e, 0x2e,
		    0x2e, 0xc4, 0xe1, 0x74, 0x58, 0xc2 },
		  16,
		  NULL },
		{ CS_MODE_64,
		  "66 evex",
		  { 0x66, 0x62, 0xf1, 0x7c, 0x08, 0x58, 0xc2 },
		  7,
		  NULL },
		{ CS_MODE_64,
		  "rex evex",
		  { 0x48, 0x62, 0xf1, 0x7c, 0x08, 0x58, 0xc2 },
		  7,
		  NULL },
		{ CS_MODE_64,
		  "rex cs vex2",
		  { 0x48, 0x2e, 0xc5, 0xf8, 0x77 },
		  5,
		  "vzeroupper ",
		  true },
		{ CS_MODE_64,
		  "addr32 vex2",
		  { 0x67, 0xc5, 0xf8, 0x77 },
		  4,
		  "vzeroupper ",
		  true },
		{ CS_MODE_64,
		  "cs evex",
		  { 0x2e, 0x62, 0xf1, 0x7c, 0x08, 0x58, 0xc2 },
		  7,
		  "vaddps xmm0, xmm0, xmm2",
		  true },
		{ CS_MODE_32,
		  "32-bit 66 vex2",
		  { 0x66, 0xc5, 0xf8, 0x77 },
		  4,
		  NULL },
		/* The source-owned APX, USER_MSR and CET decoders follow the
		 * same REX rule. */
		{ CS_MODE_64,
		  "rex apx evex",
		  { 0x40, 0x62, 0xf4, 0x7c, 0x08, 0x01, 0xc1 },
		  7,
		  NULL },
		{ CS_MODE_64,
		  "rex fs apx evex",
		  { 0x40, 0x64, 0x62, 0xf4, 0x7c, 0x08, 0x01, 0xc1 },
		  8,
		  "add ecx, eax" },
		{ CS_MODE_64,
		  "rex rex fs apx evex",
		  { 0x41, 0x48, 0x64, 0x62, 0xf4, 0x7c, 0x08, 0x01, 0xc1 },
		  9,
		  "add ecx, eax" },
		{ CS_MODE_64,
		  "rex vex urdmsr",
		  { 0x40, 0xc4, 0xe7, 0x7b, 0xf8, 0xc0, 0x78, 0x56, 0x34,
		    0x12 },
		  10,
		  NULL },
		{ CS_MODE_64,
		  "rex addr32 vex urdmsr",
		  { 0x40, 0x67, 0xc4, 0xe7, 0x7b, 0xf8, 0xc0, 0x78, 0x56, 0x34,
		    0x12 },
		  11,
		  "urdmsr rax, 0x12345678" },
		/* In a legacy encoding only the last REX before the opcode
		 * counts. */
		{ CS_MODE_64,
		  "rex.w fs wrss",
		  { 0x48, 0x64, 0x0f, 0x38, 0xf6, 0x00 },
		  6,
		  "wrssd dword ptr fs:[rax], eax" },
		{ CS_MODE_64,
		  "rex rex.w wrss",
		  { 0x40, 0x48, 0x0f, 0x38, 0xf6, 0x00 },
		  6,
		  "wrssq qword ptr [rax], rax" },
		{ CS_MODE_64,
		  "rex.w rex wrss",
		  { 0x48, 0x40, 0x0f, 0x38, 0xf6, 0x00 },
		  6,
		  "wrssd dword ptr [rax], eax" },
		/* Before a memory ModR/M, C5 is LDS, which 66 may prefix. */
		{ CS_MODE_32,
		  "32-bit 66 lds",
		  { 0x66, 0xc5, 0x07 },
		  3,
		  "lds ax, ptr [edi]" },
	};
	bool ok = true;
	size_t i;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
		ok &= check_case(&cases[i]);
	return ok ? 0 : 1;
}
