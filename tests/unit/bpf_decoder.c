// SPDX-License-Identifier: BSD-3-Clause

#include <capstone/capstone.h>
#include <stdarg.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned allocations, releases;
static bool deny_allocation;

static void *CAPSTONE_API counted_malloc(size_t size)
{
	++allocations;
	return deny_allocation ? NULL : malloc(size);
}

static void CAPSTONE_API counted_free(void *ptr)
{
	++releases;
	free(ptr);
}

static bool check_record(csh handle, cs_insn *insn, const uint8_t *bytes,
			 size_t size, bool deny, unsigned length)
{
	const uint8_t *next = bytes;
	uint64_t address = 0x1000;
	size_t left = size;
	allocations = releases = 0;
	deny_allocation = deny;
	bool ok = cs_disasm_iter(handle, &next, &left, &address, insn);
	deny_allocation = false;

	if (ok != (length != 0) || next != bytes + length ||
	    left != size - length || address != 0x1000 + length ||
	    allocations != (size >= 8) || releases != (size >= 8 && !deny)) {
		fprintf(stderr, "BPF length %zu, expected %u, allocator calls %u/%u\n",
			size, length, allocations, releases);
		return false;
	}
	return true;
}

static const char *const move_tokens[] = { "mov64", "\t", "r0", ", ", "r1" };
static unsigned token_count;
static bool tokens_match;

static int CAPSTONE_API format_token(char *dst, size_t size, const char *fmt,
				     va_list args)
{
	if (token_count >= sizeof(move_tokens) / sizeof(move_tokens[0]) ||
	    strcmp(fmt, move_tokens[token_count]) != 0)
		tokens_match = false;
	++token_count;
	if (strcmp(fmt, "r0") == 0)
		return snprintf(dst, size, "dst");
	return vsnprintf(dst, size, fmt, args);
}

static bool check_formatter(void)
{
	if (cs_support(CS_SUPPORT_DIET))
		return true;
	cs_opt_mem memory = { malloc, calloc, realloc, free, format_token };
	csh handle;
	if (cs_option(0, CS_OPT_MEM, (size_t)&memory) != CS_ERR_OK ||
	    cs_open(CS_ARCH_BPF, CS_MODE_BPF_EXTENDED, &handle) != CS_ERR_OK)
		return false;
	const uint8_t move[] = { 0xbf, 0x10, 0, 0, 0, 0, 0, 0 };
	cs_insn *insn = NULL;
	tokens_match = true;
	bool decoded = cs_disasm(handle, move, sizeof(move), 0, 1, &insn) == 1;
	bool ok = decoded && tokens_match &&
		  token_count == sizeof(move_tokens) / sizeof(move_tokens[0]) &&
		  strcmp(insn->mnemonic, "mov64") == 0 &&
		  strcmp(insn->op_str, "dst, r1") == 0;
	if (decoded)
		cs_free(insn, 1);
	cs_close(&handle);
	return ok;
}

static unsigned unsigned_immediates, signed_immediates;

static int CAPSTONE_API format_immediate(char *dst, size_t size,
					 const char *fmt, va_list args)
{
	if (strcmp(fmt, "0x%" PRIx64) == 0) {
		unsigned_immediates += va_arg(args, uint64_t) ==
				       UINT64_C(0x100000002);
		return snprintf(dst, size, "wide");
	}
	if (strcmp(fmt, "-0x%" PRIx32) == 0) {
		signed_immediates += va_arg(args, uint32_t) ==
				     UINT32_C(0x80000000);
		return snprintf(dst, size, "signed");
	}
	return vsnprintf(dst, size, fmt, args);
}

static bool check_immediate_formatter(void)
{
	if (cs_support(CS_SUPPORT_DIET))
		return true;
	cs_opt_mem memory = { malloc, calloc, realloc, free, format_immediate };
	csh handle;
	if (cs_option(0, CS_OPT_MEM, (size_t)&memory) != CS_ERR_OK ||
	    cs_open(CS_ARCH_BPF, CS_MODE_BPF_EXTENDED, &handle) != CS_ERR_OK)
		return false;
	const uint8_t code[] = { 0x18, 0, 0, 0, 2,    0, 0, 0, 0, 0, 0, 0,
				 1,    0, 0, 0, 0x15, 0, 0, 0, 0, 0, 0, 0x80 };
	cs_insn *insns = NULL;
	size_t count = cs_disasm(handle, code, sizeof(code), 0, 2, &insns);
	bool ok = count == 2 && unsigned_immediates == 1 &&
		  signed_immediates == 1 && strstr(insns[0].op_str, "wide") &&
		  strstr(insns[1].op_str, "signed");
	if (count)
		cs_free(insns, count);
	cs_close(&handle);
	return ok;
}

/* Exercise the default writer before installing the custom memory hooks. */
static bool check_offsets(void)
{
	if (cs_support(CS_SUPPORT_DIET))
		return true;

	static const uint8_t code[] = { 0x15, 0,    0,	  0,	0,    0,    0,
					0,    0x15, 0,	  0xff, 0x7f, 0,    0,
					0,    0,    0x63, 0x77, 0,    0x80, 0,
					0,    0,    0,	  0x61, 0x12, 1,    0,
					0,    0,    0,	  0,	0x20, 0,    0,
					0,    0xff, 0xff, 0xff, 0xff, 0x30, 0,
					0,    0,    3,	  0,	0,    0 };
	static const char *const operands[][6] = {
		{ "r0, 0x0, +0x0", "r0, 0x0, +0x7fff", "[r7-0x8000], r7",
		  "r2, [r1+0x1]", "[skb-0x1]", "[skb+0x3]" },
		{ "r0, 0x0, 0", "r0, 0x0, 0x7fff", "[r7-0x8000], r7",
		  "r2, [r1+0x1]", "[skb-0x1]", "[skb+0x3]" }
	};
	csh handle;
	if (cs_open(CS_ARCH_BPF, CS_MODE_BPF_EXTENDED, &handle) != CS_ERR_OK)
		return false;
	bool ok = true;
	for (unsigned mode = 0; ok && mode < 2; ++mode) {
		ok = cs_option(handle, CS_OPT_UNSIGNED,
			       mode ? CS_OPT_ON : CS_OPT_OFF) == CS_ERR_OK;
		cs_insn *insns = NULL;
		const size_t expected_count = sizeof(code) / 8;
		size_t count = cs_disasm(handle, code, sizeof(code), 0,
					 expected_count, &insns);
		ok = ok && count == expected_count;
		for (size_t i = 0; ok && i < count; ++i)
			ok = strcmp(insns[i].op_str, operands[mode][i]) == 0;
		if (count)
			cs_free(insns, count);
	}
	cs_close(&handle);
	return ok;
}

/* Indexed legacy packet loads add a signed imm32 to the source register. */
static bool check_packet_index(void)
{
	static const struct {
		uint8_t bytes[8];
		cs_mode endian;
		const char *text;
		uint32_t displacement;
	} cases[] = {
		{ { 0x40, 0x30, 0, 0, 0xff, 0xff, 0xff, 0x7f },
		  CS_MODE_LITTLE_ENDIAN, "[skb+r3+0x7fffffff]", INT32_MAX },
		{ { 0x48, 0x03, 0, 0, 0x80, 0, 0, 0 },
		  CS_MODE_BIG_ENDIAN, "[skb+r3-0x80000000]", (uint32_t)INT32_MIN },
		{ { 0x50, 0x30, 0, 0, 0, 0, 0, 0 },
		  CS_MODE_LITTLE_ENDIAN, "[skb+r3]", 0 }
	};
	/* The eight-byte packet width has no ABS or IND encoding. */
	csh probe;
	if (cs_open(CS_ARCH_BPF, CS_MODE_BPF_EXTENDED, &probe) != CS_ERR_OK)
		return false;
	bool rejected = true;
	for (unsigned i = 0; i < 2; ++i) {
		uint8_t bytes[8] = { i ? 0x58 : 0x38, 0, 0, 0, 0, 0, 0, 0 };
		cs_insn *invalid = NULL;
		size_t n = cs_disasm(probe, bytes, sizeof(bytes), 0, 1, &invalid);
		if (n) {
			rejected = false;
			cs_free(invalid, n);
		}
	}
	cs_close(&probe);
	if (!rejected)
		return false;
	if (cs_support(CS_SUPPORT_DIET))
		return true;
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
		csh handle;
		if (cs_open(CS_ARCH_BPF, CS_MODE_BPF_EXTENDED | cases[i].endian,
			    &handle) != CS_ERR_OK)
			return false;
		bool ok = cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) == CS_ERR_OK;
		for (unsigned u = 0; ok && u < 2; ++u) {
			cs_insn *insn = NULL;
			ok = cs_option(handle, CS_OPT_UNSIGNED,
				       u ? CS_OPT_ON : CS_OPT_OFF) == CS_ERR_OK;
			size_t n = cs_disasm(handle, cases[i].bytes, 8, 0, 1, &insn);
			if (n != 1) {
				ok = false;
				break;
			}
			const cs_bpf *bpf = &insn->detail->bpf;
			const cs_bpf_op *mem = &bpf->operands[0];
			ok = ok && strcmp(insn->op_str, cases[i].text) == 0 &&
			     bpf->op_count == 1 && mem->type == BPF_OP_MEM &&
			     mem->is_pkt && mem->is_signed &&
			     mem->mem.base == BPF_REG_R3 &&
			     mem->mem.disp == cases[i].displacement;
			cs_free(insn, n);
		}
		cs_close(&handle);
		if (!ok)
			return false;
	}
	return true;
}

static bool check_alu_access(void)
{
	if (cs_support(CS_SUPPORT_DIET))
		return true;

	static const struct {
		uint8_t bytes[8];
		uint8_t access;
		uint8_t read_count;
		bpf_reg first_read;
	} cases[] = {
		{ { 0xb4, 0x01, 0, 0, 42 }, CS_AC_WRITE, 0, BPF_REG_INVALID },
		{ { 0xb7, 0x01, 0, 0, 42 }, CS_AC_WRITE, 0, BPF_REG_INVALID },
		{ { 0xbc, 0x21 }, CS_AC_WRITE, 1, BPF_REG_R2 },
		{ { 0xbf, 0x11 }, CS_AC_WRITE, 1, BPF_REG_R1 },
		{ { 0xbc, 0x21, 8 }, CS_AC_WRITE, 1, BPF_REG_R2 },
		{ { 0xbf, 0x21, 16 }, CS_AC_WRITE, 1, BPF_REG_R2 },
		{ { 0xbf, 0x21, 32 }, CS_AC_WRITE, 1, BPF_REG_R2 },
		{ { 0x0f, 0x21 }, CS_AC_READ | CS_AC_WRITE, 2, BPF_REG_R1 },
		{ { 0x87, 0x01 }, CS_AC_READ | CS_AC_WRITE, 1, BPF_REG_R1 },
	};
	csh handle;
	if (cs_open(CS_ARCH_BPF, CS_MODE_BPF_EXTENDED, &handle) != CS_ERR_OK)
		return false;
	bool ok = cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) == CS_ERR_OK;
	for (size_t i = 0; ok && i < sizeof(cases) / sizeof(cases[0]); ++i) {
		cs_insn *insn;
		size_t count =
			cs_disasm(handle, cases[i].bytes, 8, 0, 1, &insn);
		if (count != 1) {
			ok = false;
			break;
		}
		cs_regs reads, writes;
		uint8_t nr, nw;
		const cs_bpf *bpf = &insn->detail->bpf;
		ok = bpf->op_count >= 1 &&
		     bpf->operands[0].type == BPF_OP_REG &&
		     bpf->operands[0].reg == BPF_REG_R1 &&
		     bpf->operands[0].access == cases[i].access &&
		     cs_regs_access(handle, insn, reads, &nr, writes, &nw) ==
			     CS_ERR_OK &&
		     nw == 1 && writes[0] == BPF_REG_R1 &&
		     nr == cases[i].read_count &&
		     (!nr || reads[0] == cases[i].first_read) &&
		     (nr < 2 || reads[1] == BPF_REG_R2);
		cs_free(insn, count);
	}
	cs_close(&handle);
	return ok;
}

int main(void)
{
	if (!check_offsets() || !check_packet_index() || !check_alu_access())
		return 1;
	cs_opt_mem memory = { counted_malloc, calloc, realloc, counted_free,
			      vsnprintf };
	if (cs_option(0, CS_OPT_MEM, (size_t)&memory) != CS_ERR_OK)
		return 1;

	static const uint8_t load64[16] = { 0x18, 0, 0, 0, 1, 0, 0, 0,
					    0, 0, 0, 0, 2, 0, 0, 0 };
	static const uint8_t move[8] = { 0xb7, 0, 0, 0, 1 };
	static const uint8_t invalid_dest[8] = { 0xb7, 0x0a, 0, 0, 1 };
	static const uint8_t ret[8] = { 0x06 };
	for (unsigned extended = 0; extended < 2; ++extended) {
		csh handle;
		if (cs_open(CS_ARCH_BPF, extended ? CS_MODE_BPF_EXTENDED :
						    CS_MODE_BPF_CLASSIC,
			    &handle) != CS_ERR_OK)
			return 1;
		cs_insn *insn = cs_malloc(handle);
		if (!insn)
			return 1;

		const uint8_t *single = extended ? move : ret;
		bool ok = check_record(handle, insn, single, 8, false, 8) &&
			  check_record(handle, insn, single, 8, true, 0);
		for (size_t n = 0; n < 8 && ok; ++n)
			ok = check_record(handle, insn, single, n, false, 0);
		if (extended) {
			for (size_t n = 8; n < 16 && ok; ++n)
				ok = check_record(handle, insn, load64, n, false, 0);
			ok = ok && check_record(handle, insn, load64, 16, false, 16) &&
			     check_record(handle, insn, load64, 16, true, 0) &&
			     check_record(handle, insn, invalid_dest, 8, false, 0);
		}
		cs_free(insn, 1);
		cs_close(&handle);
		if (!ok)
			return 1;
	}
	return check_formatter() && check_immediate_formatter() ? 0 : 1;
}
