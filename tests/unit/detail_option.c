/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include <capstone/capstone.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static bool check(bool condition, const char *message)
{
	if (!condition)
		fprintf(stderr, "CS_OPT_DETAIL check failed: %s\n", message);
	return condition;
}

// call 0x1005; ret
static const uint8_t code[] = { 0xe8, 0x00, 0x00, 0x00, 0x00, 0xc3 };

/// Whether cs_disasm gives the first instruction detail.
static bool decodes_with_detail(csh handle, bool *detail)
{
	cs_insn *insn = NULL;
	size_t count = cs_disasm(handle, code, sizeof(code), 0x1000, 0, &insn);
	if (count != 2)
		return false;
	*detail = insn[0].detail != NULL;
	cs_free(insn, count);
	return true;
}

/// Decoding with cs_disasm_iter() into an instruction cs_malloc() allocated
/// while detail was on, after detail is turned off, leaves its detail as the
/// last decode with detail filled it.
static bool test_iter(cs_arch arch, cs_mode mode, const uint8_t *insn_code,
		      size_t insn_size)
{
	csh handle = 0;
	cs_insn *insn;
	cs_detail *detail, before;
	const uint8_t *cursor;
	size_t left;
	uint64_t address;
	bool success = true;
	int i;

	if (!cs_support(arch))
		return true;
	if (!check(cs_open(arch, mode, &handle) == CS_ERR_OK, "open"))
		return false;
	cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
	insn = cs_malloc(handle);
	detail = insn->detail;
	cursor = insn_code;
	left = insn_size;
	address = 0x1000;
	success &=
		check(cs_disasm_iter(handle, &cursor, &left, &address, insn) &&
			      insn->detail == detail,
		      "decode with detail");
	before = *detail;

	cs_option(handle, CS_OPT_DETAIL, CS_OPT_OFF);
	for (i = 0; success && i < 64; i++) {
		cs_option(handle, CS_OPT_TEXT, i % 2 ? CS_OPT_ON : CS_OPT_OFF);
		cursor = insn_code;
		left = insn_size;
		address = 0x1000;
		success &= check(cs_disasm_iter(handle, &cursor, &left,
						&address, insn),
				 "decode without detail");
	}
	success &= check(insn->detail == detail, "the detail is kept");
	success &= check(memcmp(&before, detail, sizeof(before)) == 0,
			 "decodes without detail leave it as it was");

	cs_free(insn, 1);
	cs_close(&handle);
	return success;
}

/* Enabling detail after allocation leaves a text-only cache owned by the
 * caller. It can still receive each decoded instruction and advance normally. */
static bool test_cache_allocated_without_detail(cs_arch arch, cs_mode mode,
						cs_opt_value syntax,
						const uint8_t *input,
						size_t size)
{
	csh handle = 0, reference = 0;
	if (!cs_support(arch))
		return true;
	if (cs_open(arch, mode, &handle) != CS_ERR_OK)
		return false;
	/* Thumb IT state advances on each decode. Give each cursor its own
	 * handle so it consumes the input exactly once. */
	if (cs_open(arch, mode, &reference) != CS_ERR_OK) {
		cs_close(&handle);
		return false;
	}
	if (arch == CS_ARCH_X86) {
		cs_err left = cs_option(handle, CS_OPT_SYNTAX, syntax);
		cs_err right = cs_option(reference, CS_OPT_SYNTAX, syntax);
		if (left != CS_ERR_OK || right != CS_ERR_OK) {
			cs_close(&reference);
			cs_close(&handle);
			return left == right && syntax == CS_OPT_SYNTAX_ATT &&
			       (left == CS_ERR_DIET || left == CS_ERR_X86_ATT);
		}
	}
	cs_insn *plain = cs_malloc(handle);
	bool ok = check(cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) ==
				CS_ERR_OK &&
				cs_option(reference, CS_OPT_DETAIL, CS_OPT_ON) ==
					CS_ERR_OK,
			"enable detail on both handles");
	cs_insn *full = cs_malloc(reference);
	const cs_detail *storage = full ? full->detail : NULL;
	ok &= check(plain && !plain->detail && storage,
		    "allocate both iterator views");
	const uint8_t *a = input, *b = input;
	size_t na = size, nb = na;
	uint64_t ia = 0x1000, ib = ia;
	while (ok && nb) {
		ok = check(cs_disasm_iter(reference, &b, &nb, &ib, full) &&
				   cs_disasm_iter(handle, &a, &na, &ia,
						  plain) &&
				   a == b && na == nb && ia == ib &&
				   cs_errno(handle) == cs_errno(reference) &&
				   !plain->detail && full->detail == storage &&
				   plain->illegal == full->illegal &&
				   plain->address == full->address &&
				   plain->id == full->id &&
				   plain->size == full->size &&
				   plain->is_alias == full->is_alias &&
				   plain->alias_id == full->alias_id &&
				   plain->usesAliasDetails == full->usesAliasDetails &&
				   !memcmp(plain->bytes, full->bytes,
					   plain->size) &&
				   !strcmp(plain->mnemonic, full->mnemonic) &&
				   !strcmp(plain->op_str, full->op_str),
			   "detail option with a text-only iterator cache");
	}
	if (!ok)
		fprintf(stderr, "cache mismatch for arch %u, mode %u at byte %zu\n",
			(unsigned)arch, (unsigned)mode, size - nb);
	if (full)
		cs_free(full, 1);
	if (plain)
		cs_free(plain, 1);
	cs_close(&reference);
	cs_close(&handle);
	return ok;
}

typedef struct {
	cs_insn *insn;
	cs_detail *expected, *alternate;
	const uint8_t *bytes;
	size_t result;
	unsigned replace, calls;
	bool observed;
} skipdata_state;

static size_t skipdata_callback(const uint8_t *bytes, size_t size,
				size_t offset, void *opaque)
{
	skipdata_state *state = opaque;
	++state->calls;
	state->observed = state->insn->detail == state->expected &&
			  bytes == state->bytes && size == 1 && offset == 0;
	if (state->replace == 1)
		state->insn->detail = NULL;
	else if (state->replace == 2)
		state->insn->detail = state->alternate;
	return state->result;
}

/* Callback-visible detail and final restoration apply on failure as well as
 * success, including when a callback replaces the pointer itself. */
static bool test_skipdata_detail(unsigned allocated, unsigned detail,
				 unsigned text, unsigned replace,
				 unsigned result, uint8_t prefix)
{
	csh handle = 0;
	bool success = true;
	if (!check(cs_open(CS_ARCH_X86, CS_MODE_64, &handle) == CS_ERR_OK,
		   "open skipdata handle"))
		return false;
	cs_option(handle, CS_OPT_DETAIL, allocated ? CS_OPT_ON : CS_OPT_OFF);
	cs_insn *insn = cs_malloc(handle);
	if (!check(insn != NULL, "allocate skipdata instruction")) {
		cs_close(&handle);
		return false;
	}
	cs_detail *original = insn->detail;
	cs_detail alternate, before;
	memset(&alternate, 0x3c, sizeof(alternate));
	if (original) {
		memset(original, 0xa5, sizeof(*original));
		before = *original;
	}
	cs_option(handle, CS_OPT_DETAIL, detail ? CS_OPT_ON : CS_OPT_OFF);
	cs_option(handle, CS_OPT_TEXT, text ? CS_OPT_ON : CS_OPT_OFF);
	cs_option(handle, CS_OPT_SKIPDATA, CS_OPT_ON);
	skipdata_state state = { insn,	     detail ? original : NULL,
				 &alternate, &prefix,
				 result,     replace,
				 0,	     false };
	cs_opt_skipdata setup = { ".byte", skipdata_callback, &state };
	cs_option(handle, CS_OPT_SKIPDATA_SETUP, (size_t)&setup);
	const uint8_t *cursor = &prefix;
	size_t left = 1;
	uint64_t address = 0x1000;
	bool decoded = cs_disasm_iter(handle, &cursor, &left, &address, insn);
	success &= check(decoded == (result == 1), "skipdata callback result");
	success &= check(state.calls == 1 && state.observed,
			 "skipdata callback sees the selected detail state");
	success &= check(insn->detail == original,
			 "skipdata restores the original detail pointer");
	success &= check(cursor == &prefix + decoded && left == 1 - decoded &&
				 address == 0x1000 + decoded,
			 "skipdata updates cursors only on success");
	if (original && !detail)
		success &= check(memcmp(original, &before, sizeof(before)) == 0,
				 "skipdata leaves hidden detail unchanged");
	success &= check(cs_errno(handle) == CS_ERR_OK, "skipdata error state");
	cs_free(insn, 1);
	cs_close(&handle);
	return success;
}

static bool check_x86_string_detail(csh handle, const uint8_t *bytes,
				    size_t length, const cs_insn *expected,
				    bool iterator)
{
	cs_insn *actual = iterator ? cs_malloc(handle) : NULL;
	const uint8_t *cursor = bytes;
	size_t remaining = length;
	uint64_t address = 0x1000;
	bool decoded = iterator ? cs_disasm_iter(handle, &cursor, &remaining,
						 &address, actual) :
				  cs_disasm(handle, bytes, length, address, 1,
					    &actual) == 1;
	bool good = decoded && actual->id == expected->id &&
		    actual->size == length &&
		    actual->address == expected->address &&
		    !memcmp(actual->bytes, bytes, length) &&
		    !strcmp(actual->mnemonic, expected->mnemonic) &&
		    !strcmp(actual->op_str, expected->op_str) &&
		    !memcmp(actual->detail, expected->detail,
			    offsetof(cs_detail, x86) + sizeof(cs_x86));
	if (iterator)
		good &= cursor == bytes + length && !remaining &&
			address == 0x1000 + length;
	if (!cs_support(CS_SUPPORT_DIET) && decoded) {
		cs_regs r1 = { 0 }, w1 = { 0 }, r2 = { 0 }, w2 = { 0 };
		uint8_t nr1, nw1, nr2, nw2;
		good &= cs_regs_access(handle, expected, r1, &nr1, w1, &nw1) ==
				CS_ERR_OK &&
			cs_regs_access(handle, actual, r2, &nr2, w2, &nw2) ==
				CS_ERR_OK &&
			nr1 == nr2 && nw1 == nw2 &&
			!memcmp(r1, r2, sizeof(r1)) &&
			!memcmp(w1, w2, sizeof(w1));
	}
	if (actual)
		cs_free(actual, 1);
	return good;
}

static bool test_x86_string_detail_flags(void)
{
	static const cs_mode modes[] = { CS_MODE_16, CS_MODE_32, CS_MODE_64 };
	static const cs_opt_value syntaxes[] = { CS_OPT_SYNTAX_INTEL,
						 CS_OPT_SYNTAX_ATT,
						 CS_OPT_SYNTAX_MASM };
	static const uint8_t opcodes[] = { 0xa4, 0xa5, 0xa6, 0xa7, 0xaa,
					   0xab, 0xac, 0xad, 0xae, 0xaf,
					   0x6c, 0x6d, 0x6e, 0x6f };
	unsigned comparisons = 0;
	for (unsigned mode = 0; mode < 3; ++mode) {
		csh handle;
		if (cs_open(CS_ARCH_X86, modes[mode], &handle))
			return false;
		for (unsigned syntax = 0; syntax < 3; ++syntax) {
			if (cs_option(handle, CS_OPT_SYNTAX, syntaxes[syntax]))
				continue; // Syntax can be disabled at build time.
			for (unsigned prefix = 0;
			     prefix < (mode == 2 ? 32 : 16); ++prefix) {
				for (unsigned ci = 0; ci < sizeof(opcodes);
				     ++ci) {
					uint8_t bytes[6];
					size_t length = 0;
					if (prefix & 1)
						bytes[length++] = 0x66;
					if (prefix & 2)
						bytes[length++] = 0x67;
					if (prefix & 4)
						bytes[length++] = 0x64;
					if (prefix & 8)
						bytes[length++] = 0xf3;
					if (prefix & 16)
						bytes[length++] = 0x48;
					bytes[length++] = opcodes[ci];
					cs_option(handle, CS_OPT_DETAIL,
						  CS_OPT_OFF);
					cs_option(handle, CS_OPT_DETAIL,
						  CS_OPT_ON);
					cs_insn *expected = NULL;
					if (cs_disasm(handle, bytes, length,
						      0x1000, 1,
						      &expected) != 1) {
						cs_close(&handle);
						return false;
					}
					unsigned memories = 0;
					for (unsigned i = 0;
					     i < expected->detail->x86.op_count;
					     ++i)
						memories +=
							expected->detail->x86
								.operands[i]
								.type ==
							X86_OP_MEM;
					if (!check(memories == (ci < 4 ? 2 : 1),
						   "string memory operands")) {
						cs_free(expected, 1);
						cs_close(&handle);
						return false;
					}
					for (unsigned flags = 1; flags < 16;
					     ++flags) {
						cs_option(handle, CS_OPT_DETAIL,
							  CS_OPT_OFF);
						cs_option(handle, CS_OPT_DETAIL,
							  flags);
						for (unsigned iter = 0;
						     iter < 2; ++iter) {
							bool good =
								check_x86_string_detail(
									handle,
									bytes,
									length,
									expected,
									iter);
							if (!good) {
								fprintf(stderr,
									"string detail flags: mode=%u syntax=%u prefix=%u opcode=%02x flags=%u iter=%u\n",
									mode,
									syntax,
									prefix,
									opcodes[ci],
									flags,
									iter);
								cs_free(expected,
									1);
								cs_close(
									&handle);
								return false;
							}
							++comparisons;
						}
					}
					cs_free(expected, 1);
				}
			}
		}
		cs_close(&handle);
	}
	printf("Compared %u string detail flag/API/prefix combinations\n",
	       comparisons);
	return comparisons != 0;
}

int main(void)
{
	// bl 0x1000
	static const uint8_t aarch64_code[] = { 0x00, 0x00, 0x00, 0x94 };
	csh handle = 0;
	bool detail = false;
	bool success = test_x86_string_detail_flags();

	if (!check(cs_open(CS_ARCH_X86, CS_MODE_64, &handle) == CS_ERR_OK,
		   "open 64-bit mode"))
		return 1;
	success &= check(decodes_with_detail(handle, &detail) && !detail,
			 "detail is off by default");

	cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
	success &= check(decodes_with_detail(handle, &detail) && detail,
			 "CS_OPT_ON turns detail on");

	success &=
		check(cs_option(handle, CS_OPT_DETAIL, CS_OPT_OFF) == CS_ERR_OK,
		      "the option is accepted");
	success &= check(decodes_with_detail(handle, &detail) && !detail,
			 "CS_OPT_OFF turns detail off again");

	cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
	cs_option(handle, CS_OPT_DETAIL, CS_OPT_DETAIL_REAL);
	success &= check(decodes_with_detail(handle, &detail) && detail,
			 "CS_OPT_DETAIL_REAL keeps detail on");
	cs_option(handle, CS_OPT_DETAIL, CS_OPT_OFF);
	success &= check(decodes_with_detail(handle, &detail) && !detail,
			 "CS_OPT_OFF clears CS_OPT_DETAIL_REAL too");

	cs_close(&handle);

	success &= test_iter(CS_ARCH_X86, CS_MODE_64, code, sizeof(code));
	static const uint8_t mov_add_ret[] = { 0x8b, 0x43, 0x10,
					       0x01, 0xd0, 0xc3 };
	static const uint8_t riscv_add[] = { 0x33, 0x85, 0xc5, 0x00 };
	static const uint8_t evm_add[] = { 0x01 };
	static const uint8_t xcore_get[] = { 0xfe, 0x0f };
	static const uint8_t tms_add[] = { 0x01, 0xac, 0x88, 0x40 };
	success &= test_cache_allocated_without_detail(CS_ARCH_X86, CS_MODE_32,
						       CS_OPT_SYNTAX_INTEL,
						       mov_add_ret,
						       sizeof(mov_add_ret));
	success &= test_cache_allocated_without_detail(CS_ARCH_X86, CS_MODE_32,
						       CS_OPT_SYNTAX_ATT,
						       mov_add_ret,
						       sizeof(mov_add_ret));
	/* Reuse a text-only cache after enabling detail. Cross the boundary
	 * between direct 16-bit output and the ordinary prefix reader. */
	static const uint8_t real16[] = {
		0x8b, 0x02, 0xf3, 0xa5, 0x66, 0xf7, 0xe3, 0x67, 0x8b,
		0x44, 0x24, 4,	  0x66, 0x66, 0x85, 0xc0, 0x75, 0xfc,
	};
	success &= test_cache_allocated_without_detail(CS_ARCH_X86, CS_MODE_16,
						       CS_OPT_SYNTAX_INTEL,
						       real16, sizeof(real16));
	success &= test_cache_allocated_without_detail(CS_ARCH_X86, CS_MODE_16,
						       CS_OPT_SYNTAX_ATT,
						       real16, sizeof(real16));
	/* ite eq; moveq r0, r1; movne r0, r2; mov r0, r3 */
	static const uint8_t thumb_it[] = { 0x0c, 0xbf, 0x08, 0x46,
					    0x10, 0x46, 0x18, 0x46 };
	success &= test_cache_allocated_without_detail(
		CS_ARCH_ARM, CS_MODE_THUMB, CS_OPT_SYNTAX_DEFAULT, thumb_it,
		sizeof(thumb_it));
	if (!cs_support(CS_SUPPORT_X86_REDUCE)) {
		/* PE32 libjpeg-turbo SSE2 and AVX2 absolute-memory operands. */
		static const uint8_t packed[] = {
			0x66, 0x0f, 0xf5, 0x0d, 0x20, 0x94, 0x00, 0x6b,
			0xc5, 0xf5, 0xf5, 0x0d, 0xa0, 0x99, 0x01, 0x6b,
		};
		success &= test_cache_allocated_without_detail(
			CS_ARCH_X86, CS_MODE_32, CS_OPT_SYNTAX_INTEL, packed,
			sizeof(packed));
		success &= test_cache_allocated_without_detail(
			CS_ARCH_X86, CS_MODE_32, CS_OPT_SYNTAX_ATT, packed,
			sizeof(packed));
	}
	success &= test_cache_allocated_without_detail(
		CS_ARCH_RISCV, CS_MODE_RISCV64, CS_OPT_SYNTAX_DEFAULT,
		riscv_add, sizeof(riscv_add));
	success &= test_cache_allocated_without_detail(CS_ARCH_EVM, 0,
						       CS_OPT_SYNTAX_DEFAULT,
						       evm_add,
						       sizeof(evm_add));
	success &= test_cache_allocated_without_detail(CS_ARCH_XCORE, 0,
						       CS_OPT_SYNTAX_DEFAULT,
						       xcore_get,
						       sizeof(xcore_get));
	success &= test_cache_allocated_without_detail(
		CS_ARCH_TMS320C64X, CS_MODE_BIG_ENDIAN, CS_OPT_SYNTAX_DEFAULT,
		tms_add, sizeof(tms_add));
	success &= test_iter(CS_ARCH_AARCH64, CS_MODE_ARM, aarch64_code,
			     sizeof(aarch64_code));
	static const uint8_t ppc64le_addi[] = { 0x01, 0x00, 0x63, 0x38 };
	success &= test_iter(CS_ARCH_PPC, CS_MODE_64, ppc64le_addi,
			     sizeof(ppc64le_addi));
	const uint8_t truncated[] = { 0x0f, 0xc4, 0xc5 };
	for (unsigned p = 0; p < sizeof(truncated); ++p)
		for (unsigned allocated = 0; allocated < 2; ++allocated)
			for (unsigned with_detail = 0; with_detail < 2;
			     ++with_detail)
				for (unsigned text = 0; text < 2; ++text)
					for (unsigned replace = 0; replace < 3;
					     ++replace)
						for (unsigned result = 0;
						     result < 3; ++result)
							success &= test_skipdata_detail(
								allocated,
								with_detail,
								text, replace,
								result,
								truncated[p]);
	return success ? 0 : 1;
}
