/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include "../../arch/X86/X86ScanAdapter.h"
#include "../../cs_priv.h"
#include "../../WordTemplateOutput.h"
#include "../../utils.h"
#include <stdio.h>
#include <string.h>

/* An unrelated custom mnemonic selects the ordinary Intel decoder. Compare
 * both public records, including the parts an iterator leaves untouched. */
static bool (*private_iter)(csh, const uint8_t **, size_t *, uint64_t *,
			    cs_insn *) = X86_disasmIter;

static bool compare_record(csh handles[2], const uint8_t *input, size_t length,
			   unsigned seed, uint64_t address, bool buffer)
{
	cs_insn insn[2];
	cs_detail detail[2];
	const uint8_t *cursor[2] = { input, input };
	size_t left[2] = { length, length };
	uint64_t ip[2] = { address, address };
	bool ok[2];
	for (unsigned side = 0; side < 2; ++side) {
		memset(&insn[side], seed, sizeof(insn[side]));
		memset(&detail[side], seed, sizeof(detail[side]));
		insn[side].is_alias = insn[side].usesAliasDetails = false;
		insn[side].illegal = false;
		insn[side].detail = buffer ? &detail[side] : NULL;
		ok[side] = (side ? cs_disasm_iter : private_iter)(
			handles[side], &cursor[side], &left[side], &ip[side],
			&insn[side]);
		if (insn[side].detail != (buffer ? &detail[side] : NULL))
			return false;
		insn[side].detail = NULL;
	}
	if (ok[0] == ok[1] && cursor[0] == cursor[1] && left[0] == left[1] &&
	    ip[0] == ip[1] && cs_errno(handles[0]) == cs_errno(handles[1]) &&
	    !memcmp(&insn[0], &insn[1], sizeof(cs_insn)) &&
	    !memcmp(&detail[0], &detail[1], sizeof(cs_detail)))
		return true;
	fprintf(stderr, "x86 output mismatch at length %zu bytes", length);
	for (size_t i = 0; i < length; ++i)
		fprintf(stderr, " %02x", input[i]);
	fputc('\n', stderr);
	return false;
}

static bool compare_at(csh handles[2], const uint8_t *input, size_t length,
		       unsigned seed, uint64_t address)
{
	return compare_record(handles, input, length, seed, address, true);
}

static bool compare(csh handles[2], const uint8_t *input, size_t length,
		    unsigned seed)
{
	return compare_at(handles, input, length, seed, UINT64_MAX - seed);
}

static bool check_branches(csh handles[2])
{
	const uint32_t bits[] = { 0,	1,    9,	  10,	     0x7f,
				  0x80, 0xff, 0x80000000, 0xffffffff };
	for (unsigned op = 0; op < 256; ++op) {
		bool near_jcc = op >= 0x80 && op <= 0x8f;
		bool short_jump = (op >= 0x70 && op <= 0x7f) || op == 0xeb;
		if (!near_jcc && !short_jump && op != 0xe8 && op != 0xe9)
			continue;
		size_t offset = near_jcc ? 2 : 1, width = short_jump ? 1 : 4;
		uint8_t bytes[6] = { 0x0f };
		bytes[offset - 1] = (uint8_t)op;
		for (unsigned i = 0; i < sizeof(bits) / sizeof(bits[0]); ++i) {
			for (unsigned j = 0; j < width; ++j)
				bytes[offset + j] =
					(uint8_t)(bits[i] >> (8 * j));
			for (size_t length = 1; length <= offset + width;
			     ++length)
				if (!compare(handles, bytes, length, i))
					return false;
		}
	}
	/* Exercise every possible leading nibble, including address wraparound. */
	const uint8_t jump[] = { 0xeb, 0 };
	for (unsigned shift = 0; shift < 64; shift += 4) {
		for (uint64_t top = 1; top <= 15; ++top) {
			uint64_t first = top << shift;
			for (unsigned n = 0; n < 3; ++n) {
				uint64_t target = first + n - 1;
				if (!compare_at(handles, jump, sizeof(jump), n,
						target - sizeof(jump)))
					return false;
			}
		}
	}
	return true;
}

static void custom_postprinter(csh handle, cs_insn *insn, SStream *stream,
			       MCInst *mci)
{
	(void)handle;
	(void)insn;
	(void)mci;
	strcpy(stream->buffer, "custom\toperand");
}

static void custom_id(cs_struct *handle, cs_insn *insn, unsigned int id)
{
	(void)handle;
	(void)id;
	insn->id = X86_INS_INT3;
}

static bool check_callbacks(csh handles[2])
{
	const uint8_t nop = 0x90, push = 0x50;
	cs_struct *a = (cs_struct *)(uintptr_t)handles[0];
	cs_struct *b = (cs_struct *)(uintptr_t)handles[1];
	PostPrinter_t original = a->post_printer;
	a->post_printer = b->post_printer = custom_postprinter;
	if (!compare(handles, &nop, 1, 0x5a))
		return false;
	a->post_printer = b->post_printer = original;
	a->insn_id = b->insn_id = custom_id;
	return compare(handles, &push, 1, 0xa5);
}

static bool check_memory(csh handles[2], cs_mode mode)
{
	uint8_t bytes[4];
	for (unsigned prefix = 0; prefix <= (mode == CS_MODE_64 ? 16u : 0u);
	     ++prefix) {
		bytes[0] = prefix ? (uint8_t)(0x3f + prefix) : 0;
		for (unsigned op = 0x88; op <= 0x8b; ++op) {
			bytes[1] = (uint8_t)op;
			for (unsigned mr = 0; mr < 0x80; ++mr) {
				bytes[2] = (uint8_t)mr;
				for (unsigned n = 0;
				     n < (mr >= 0x40 ? 256u : 1u); ++n) {
					bytes[3] = (uint8_t)n;
					size_t len = 2 + (prefix != 0) +
						     (mr >= 0x40);
					if (!compare(handles,
						     bytes + (prefix == 0), len,
						     mr ^ n))
						return false;
				}
			}
		}
	}
	return true;
}

static bool check_mov_imm32(csh handles[2], cs_mode mode)
{
	static const uint32_t boundaries[] = {
		0,    1,     9,	     10,	 15,	     16,	0x7f,
		0x80, 0x100, 0xffff, 0x7fffffff, 0x80000000, 0xffffffff
	};
	for (unsigned p = 0; p <= (mode == CS_MODE_64 ? 16u : 0u); ++p) {
		for (unsigned op = 0xb8; op <= 0xbf; ++op) {
			for (unsigned sample = 0; sample < 1024; ++sample) {
				uint32_t imm =
					sample < sizeof(boundaries) /
								sizeof(boundaries
									       [0]) ?
						boundaries[sample] :
						sample * UINT32_C(2654435761);
				uint8_t bytes[] = { (uint8_t)(0x3f + p),
						    (uint8_t)op,
						    (uint8_t)imm,
						    (uint8_t)(imm >> 8),
						    (uint8_t)(imm >> 16),
						    (uint8_t)(imm >> 24),
						    0x11,
						    0x22,
						    0x33,
						    0x44 };
				const uint8_t *code = bytes + !p;
				size_t size = sizeof(bytes) - !p;
				if (!compare(handles, code, size, sample) ||
				    !compare(handles, code,
					     (sample + op) % size, p))
					return false;
			}
		}
	}
	return true;
}

static bool check_sib_base_mov(csh handles[2], cs_mode mode)
{
	for (unsigned p = 0; p <= (mode == CS_MODE_64 ? 16u : 0u); ++p)
		for (unsigned opcode = 0x88; opcode <= 0x8b; ++opcode)
			for (unsigned reg_mod = 0; reg_mod < 16; ++reg_mod)
				for (unsigned sib = 0; sib < 256; ++sib) {
					uint8_t bytes[] = {
						(uint8_t)(0x3f + p),
						(uint8_t)opcode,
						(uint8_t)(((reg_mod & 8) << 3) |
							  ((reg_mod & 7) << 3) |
							  4),
						(uint8_t)sib,
						(uint8_t)(sib ^ reg_mod ^ p),
						0xfe,
						0xff,
						0
					};
					const uint8_t *code = bytes + !p;
					size_t len = sizeof(bytes) - !p;
					if (!compare(handles, code, len, sib) ||
					    !compare(handles, code,
						     (reg_mod + sib + p) % len,
						     opcode))
						return false;
				}
	return true;
}

static bool check_shift_immediate(csh handles[2], cs_mode mode)
{
	for (unsigned p = 0; p < (mode == CS_MODE_64 ? 17u : 1u); ++p) {
		uint8_t rex = p ? (uint8_t)(0x3f + p) : 0;
		for (unsigned modrm = 0xc0; modrm <= 0xff; ++modrm) {
			for (unsigned count = 0; count < 256; ++count) {
				uint8_t bytes[] = { rex, 0xc1, (uint8_t)modrm,
						    (uint8_t)count };
				size_t length = 3 + !!rex;
				if (!compare(handles, bytes + !rex, length,
					     count))
					return false;
				if (!count)
					for (size_t n = 0; n < length; ++n)
						if (!compare(handles,
							     bytes + !rex, n,
							     modrm))
							return false;
			}
		}
	}
	return true;
}

static bool check_push_immediates(csh handles[2])
{
	for (unsigned op = 0x68; op <= 0x6a; op += 2) {
		for (unsigned n = 0; n < 4096; ++n) {
			uint32_t imm = n < 256 ? n : n * UINT32_C(2654435761);
			uint8_t code[] = { (uint8_t)op, (uint8_t)imm,
					   (uint8_t)(imm >> 8),
					   (uint8_t)(imm >> 16),
					   (uint8_t)(imm >> 24) };
			for (unsigned length = 0; length <= sizeof(code);
			     ++length)
				if (!compare(handles, code, length, n))
					return false;
		}
	}
	return true;
}

static bool check_lea(csh handles[2], cs_mode mode)
{
	/* Exhaust all SIB index and scale fields, including R12 versus RIZ,
	 * REX.B with no base, and every truncated disp32. */
	if (mode == CS_MODE_64) {
		for (unsigned rex = 0x48; rex <= 0x4f; ++rex)
			for (unsigned sib = 5; sib < 256; sib += 8)
				for (unsigned mr = 4; mr < 64; mr += 8) {
					const uint8_t data[] = { (uint8_t)rex,
								 0x8d,
								 (uint8_t)mr,
								 (uint8_t)sib,
								 0,
								 0,
								 0,
								 0x80 };
					for (unsigned n = 0; n <= sizeof(data);
					     ++n)
						if (!compare(handles, data, n,
							     rex + mr + sib))
							return false;
				}
	}

	static const uint32_t edges[] = { 0,	      1,	  9,
					  10,	      0x7f,	  0x80,
					  0x7fffffff, 0x80000000, 0xfffffff6,
					  0xffffffff };
	for (unsigned p = 0; p <= (mode == CS_MODE_64 ? 16u : 0u); ++p)
		for (unsigned mr = 0; mr < 256; ++mr)
			for (unsigned j = 0;
			     j < sizeof(edges) / sizeof(edges[0]); ++j) {
				const uint32_t v = edges[j];
				const bool sib = (mr & 7) == 4 && mr < 0xc0;
				uint8_t bytes[10] = { (uint8_t)(p + 0x3f), 0x8d,
						      (uint8_t)mr, 0x24 };
				unsigned at = 3 + sib;
				if (sib && (j & 1))
					bytes[3] = (uint8_t)(mr + 31 * j);
				for (unsigned i = 0; i < 4; ++i)
					bytes[at + i] = (uint8_t)(v >> (8 * i));
				for (unsigned n = 0; n <= at + 4 - !p; ++n)
					if (!compare(handles, bytes + !p, n,
						     mr + p + j))
						return false;
			}
	return true;
}

/* Compare public buffers, padding, failure cursors and every truncation. */
static bool check_mov_disp32(csh handles[2], cs_mode mode)
{
	static const uint32_t disps[] = { 0,	      1,	  9,
					  10,	      0x80,	  0x7fffffff,
					  0x80000000, 0xfffffff6, 0xffffffff };
	for (unsigned p = 0; p <= (mode == CS_MODE_64 ? 16u : 0u); ++p) {
		for (unsigned op = 0x88; op <= 0x8b; ++op) {
			for (unsigned mr = 0; mr < 0xc0; ++mr) {
				if (mr < 0x80 && (mr & 0xc7) != 5 &&
				    (mr & 0xc7) != 4)
					continue;
				for (unsigned j = 0;
				     j < sizeof(disps) / sizeof(disps[0]);
				     ++j) {
					uint8_t bytes[8] = {
						(uint8_t)(0x3f + p),
						(uint8_t)op, (uint8_t)mr, 0x24
					};
					const bool sib = (mr & 7) == 4;
					if (sib && (j & 1))
						bytes[3] =
							(uint8_t)(37 * j + mr);
					const unsigned offset = 3 + sib;
					for (unsigned k = 0; k < 4; ++k)
						bytes[offset + k] =
							(uint8_t)(disps[j] >>
								  (8 * k));
					for (size_t len = 0;
					     len <= offset + 4 - !p; ++len) {
						if (!compare(handles,
							     bytes + !p, len,
							     mr + j + p))
							return false;
					}
				}
			}
		}
	}
	return true;
}

static bool check_group1(csh handles[2], cs_mode mode)
{
	uint8_t bytes[4];
	for (unsigned p = 0; p <= (mode == CS_MODE_64 ? 16u : 0u); ++p) {
		bytes[0] = p ? (uint8_t)(0x3f + p) : 0;
		bytes[1] = 0x83;
		for (unsigned mr = 0xc0; mr < 256; ++mr)
			for (unsigned imm = 0; imm < 256; ++imm) {
				bytes[2] = (uint8_t)mr;
				bytes[3] = (uint8_t)imm;
				if (!compare(handles, bytes + !p, 3 + !!p,
					     imm ^ mr ^ p))
					return false;
			}
	}
	return true;
}

static bool check_evex_extract(csh handles[2])
{
	static const uint8_t opcodes[] = { 0x19, 0x1b, 0x39, 0x3b };
	for (unsigned op = 0; op < sizeof(opcodes); ++op)
		for (unsigned wl = 0; wl < 8; ++wl)
			for (unsigned pair = 0; pair < 1024; ++pair) {
				const unsigned dst = pair & 31, src = pair >> 5;
				const unsigned ext =
					((src & 8) << 4) | ((dst & 16) << 2) |
					((dst & 8) << 2) | (src & 16);
				uint8_t b[] = {
					0x62,
					(uint8_t)((0xf0 ^ ext) | 3),
					(uint8_t)(0x7d | (wl >> 2) << 7),
					(uint8_t)(8 | (wl & 3) << 5),
					opcodes[op],
					(uint8_t)(0xc0 | (src & 7) << 3 |
						  (dst & 7)),
					(uint8_t)(pair * 37)
				};
				if (!compare(handles, b, sizeof(b), pair) ||
				    !compare(handles, b, pair % sizeof(b),
					     pair))
					return false;
				b[2] ^= (pair & 1) ? (1u << ((pair >> 1) & 7)) :
						     0;
				b[3] ^= (pair & 1) ? 0 :
						     (1u << ((pair >> 1) & 7));
				if (!compare(handles, b, sizeof(b), pair))
					return false;
			}
	return true;
}

static bool check_evex(csh handles[2])
{
	/* Every SIB, every extension bit and each displacement form. Vary
     * the vector length, full-vector tuple and direction independently. */
	for (unsigned sib = 0; sib < 256; ++sib)
		for (unsigned ext = 0; ext < 16; ++ext)
			for (unsigned mod = 0; mod < 3; ++mod)
				for (unsigned load = 0; load < 2; ++load) {
					uint8_t code[] = {
						0x62,
						(uint8_t)(ext << 4 | 1),
						(uint8_t)(0x7c |
							  (1 + (ext + sib) % 3) |
							  ((sib & 1) << 7)),
						(uint8_t)(8 | ((sib + ext) % 3)
								      << 5),
						(uint8_t)(load ? 0x6f : 0x7f),
						(uint8_t)(mod << 6 |
							  ((sib + ext) & 7)
								  << 3 |
							  4),
						(uint8_t)sib,
						0x80,
						0xff,
						0,
						0x80
					};
					const unsigned length =
						7 +
						(mod == 2 || (!mod &&
							      (sib & 7) == 5) ?
							 4 :
							 mod);
					if (!compare(handles, code, length,
						     sib) ||
					    !compare(handles, code, length - 1,
						     ext))
						return false;
				}
	/* Compare all EVEX embedded rounding modes, truncations, and register
	 * extensions for packed arithmetic. Include masked and memory forms. */
	for (unsigned n = 0; n < 4096; ++n) {
		const uint8_t ops[] = { 0x58, 0x59, 0x5c, 0x5e,
					0x98, 0xa8, 0xb8, 0xbc };
		const unsigned family = n & 7;
		const uint8_t bytes[] = {
			0x62,
			(uint8_t)((n & 0xf0) | (family < 4 ? 1 : 2)),
			(uint8_t)(((n >> 3) & 0xf8) | 4 | ((n >> 10) & 3)),
			(uint8_t)((((n >> 5) & 3) << 5) | 0x10 |
				  ((n >> 4) & 8) | (n % 13 == 0 ? 1 : 0)),
			ops[family],
			(uint8_t)((n % 11 == 0 ? 0x40 : 0xc0) |
				  ((n >> 1) & 63)),
			0x80,
			0,
			0,
			0
		};
		const size_t extent = n % 5 == 0 ? (n >> 8) % 7 : sizeof(bytes);
		if (!compare(handles, bytes, extent, n))
			return false;
	}

	static const uint16_t forms[] = { 0x1ef, 0x2dc, 0x2dd, 0x2de, 0x2df,
					  0x344, 0x325, 0x1fe, 0x200 };
	static const uint8_t tails[] = { 0,    4,    0x45, 0x85,
					 0xc0, 0xcb, 0xf7, 0xff };
	for (unsigned i = 0; i < sizeof(forms) / sizeof(forms[0]); ++i)
		for (unsigned reg = 0; reg < 32; ++reg)
			for (unsigned wl = 0; wl < 8; ++wl)
				for (unsigned j = 0; j < sizeof(tails); ++j) {
					uint8_t bytes[12] = {
						0x62,
						(uint8_t)((reg << 4) |
							  (forms[i] >> 8)),
						(uint8_t)(((wl & 4) << 5) |
							  ((reg & 15) << 3) |
							  5),
						(uint8_t)(((wl & 3) << 5) |
							  ((reg >> 4) << 3)),
						(uint8_t)forms[i],
						tails[j],
						5,
						0x80,
						0xff,
						9,
						0,
						0x7f
					};
					for (size_t n = 5; n <= sizeof(bytes);
					     ++n)
						if (!compare(handles, bytes, n,
							     reg ^ wl ^ j))
							return false;
				}
	return true;
}

static bool check_vex_indexed(csh handles[2])
{
	/* BMI2 count and source are distinct; preserve the R12 index
	 * when VEX.X changes a stack SIB. */
	for (unsigned rxb = 0; rxb < 8; rxb++)
		for (unsigned flags = 0; flags < 256; flags++)
			for (unsigned rm = 0; rm < 8; rm++) {
				const uint8_t code[] = {
					0xc4,
					(uint8_t)((rxb << 5) | 2),
					(uint8_t)flags,
					0xf7,
					(uint8_t)(0x78 | rm),
					0x24,
					0x80
				};
				for (unsigned n = 4; n <= sizeof(code); ++n)
					if (!compare(handles, code, n,
						     flags + rm + rxb))
						return false;
			}

	/* The projection requires a full lookahead window. Compare the
	 * direct writer, its short-window fallback and an invalid map.
	 * Exercise absent base/index, extended index and negative disp32. */
	for (unsigned rxb = 0; rxb < 8; ++rxb)
		for (unsigned sib = 0; sib < 256; ++sib) {
			uint8_t input[24] = { 0xc4, (uint8_t)((rxb << 5) | 2),
					      0x65, 0xa8,
					      0x14, (uint8_t)sib,
					      0,    0,
					      0,    0x80 };
			for (size_t n = 23; n <= sizeof(input); ++n)
				if (!compare(handles, input, n, sib ^ rxb))
					return false;
			input[1] &= 0xe0;
			if (!compare(handles, input, sizeof(input), sib))
				return false;
		}

	const uint8_t base_shapes[][9] = {
		{ 0xc5, 0xdd, 0xfe, 0x22 },
		{ 0xc4, 0x42, 0xed, 0xa8, 0x45, 0xf6 },
		{ 0xc4, 0x42, 0xed, 0xa8, 0x85, 0x00, 0x00, 0x00, 0x80 },
	};
	const unsigned lengths[] = { 4, 6, 9 };
	for (unsigned i = 0; i < ARR_SIZE(base_shapes); ++i)
		for (unsigned n = 1; n <= lengths[i]; ++n)
			if (!compare(handles, base_shapes[i], n, n))
				return false;
	for (unsigned fma = 0; fma < 2; ++fma)
		for (unsigned p = 0; p < (fma ? 128u : 4u); ++p)
			for (unsigned m = 0; m < 16; ++m)
				for (unsigned sib = 0; sib < 256; ++sib) {
					const unsigned rxb = p & 7;
					uint8_t bytes[] = {
						0xc4,
						(uint8_t)((rxb << 5) | 2),
						(uint8_t)(((p >> 3) << 3) |
							  ((m & 1) << 2) | 1),
						0xa8,
						(uint8_t)(((m & 8) << 3) |
							  ((m & 7) << 3) | 4),
						(uint8_t)sib,
						(uint8_t)(sib ^ p ^ m),
						0x80,
						1,
						0xff,
						0
					};
					if (!fma) {
						bytes[1] = 0xc5;
						bytes[2] = (uint8_t)(0x78 |
								     ((p & 1)
								      << 7) |
								     ((p & 2)
								      << 1));
						bytes[3] = 0x28;
					}
					const uint8_t *start = bytes + !fma;
					const size_t len = sizeof(bytes) - !fma;
					if (!compare(handles, start, len,
						     sib ^ p) ||
					    !compare(handles, start,
						     (sib + p + m) % len, m))
						return false;
				}
	return true;
}

static bool check_plain_evex_registers(csh handles[2])
{
	const uint8_t rip[] = { 0x62, 0xf1, 0x65, 0x48, 0xfe,
				0x1d, 0x73, 0x70, 0x33, 0x00 };
	uint8_t specimen[sizeof(rip)];
	for (unsigned k = 0; k < 8; ++k) {
		memcpy(specimen, rip, sizeof(rip));
		specimen[1] ^= (uint8_t)((k & 3) << 5);
		if (k & 4)
			specimen[9] = 0x80;
		for (size_t n = 1; n <= sizeof(specimen); ++n)
			if (!compare(handles, specimen, n, k))
				return false;
	}

	// EVEX.0F C6 uses an imm8 even without the 0F3A map. Test both
	// widths, high registers, reserved forms and a missing control byte.
	for (unsigned w = 0; w < 2; ++w)
		for (unsigned ll = 0; ll < 3; ++ll)
			for (unsigned value = 0; value < 256; ++value) {
				uint8_t code[] = {
					0x62, 0x01, (uint8_t)(4 | w * 0x81),
					(uint8_t)(ll << 5), 0xc6, 0xff,
					(uint8_t)value
				};
				if (!compare(handles, code, 7, value) ||
				    !compare(handles, code, 6, value))
					return false;
				code[3] |= 1; // merging mask
				if (!compare(handles, code, 7, value))
					return false;
				code[3] |= 0x80; // zeroing mask
				if (!compare(handles, code, 7, value))
					return false;
				code[3] = (uint8_t)((ll << 5) | 0x10);
				if (!compare(handles, code, 7, value))
					return false;
			}
	// Unmasked EVEX.0F3A shuffles take a seventh control byte.
	uint8_t shuffle[] = { 0x62, 0xf3, 0xdd, 0x48, 0x43, 0xdc, 0 };
	for (unsigned value = 0; value < 256; ++value) {
		shuffle[6] = (uint8_t)value;
		if (!compare(handles, shuffle, sizeof(shuffle), value) ||
		    !compare(handles, shuffle, sizeof(shuffle) - 1, value))
			return false;
	}
	static const uint8_t flags[] = { 0,    8,    0x28, 0x48,
					 0x68, 0x18, 0x49, 0xc9 };
	for (unsigned map = 1; map <= 3; ++map)
		for (unsigned op = 0; op <= 255; ++op)
			for (unsigned wpp = 0; wpp < 8; ++wpp)
				for (unsigned k = 0; k < sizeof(flags); ++k) {
					const uint8_t p1 =
						(uint8_t)((wpp / 4 << 7) |
							  (wpp % 4) | 4 |
							  ((k & 1) ? 0x78 :
								     0x28));
					uint8_t b[] = {
						0x62,
						(uint8_t)(((k * 5 + op) << 4) | map),
						p1,
						flags[k],
						(uint8_t)op,
						(uint8_t)(0xc0 | ((op * 7 + k) & 63))
					};
					if (!compare(handles, b, sizeof(b),
						     op ^ k) ||
					    !compare(handles, b, sizeof(b) - 1,
						     k))
						return false;
				}
	return true;
}
static bool check_legacy_map38_registers(csh handles[2])
{
	static const uint8_t opcodes[] = { 0x00, 0x17, 0x40, 0xdc, 0xde, 0xff };
	for (unsigned p = 0; p <= 16; ++p)
		for (unsigned n = 0; n < sizeof(opcodes); ++n)
			for (unsigned mr = 0xc0; mr <= 0xff; ++mr) {
				uint8_t bytes[] = {
					0x66, (uint8_t)(0x3f + p), 0x0f,
					0x38, opcodes[n],	   (uint8_t)mr
				};
				if (!p)
					bytes[1] = 0x66;
				const uint8_t *start = bytes + !p;
				const size_t length = sizeof(bytes) - !p;
				if (!compare(handles, start, length, mr) ||
				    !compare(handles, start, length - 1, mr))
					return false;
			}
	return true;
}

static bool check_legacy_register_immediates(csh handles[2])
{
	static const uint8_t values[] = { 0, 9, 10, 15, 16, 127, 128, 255 };
	for (unsigned p = 0; p <= 16; ++p)
		for (unsigned opcode = 0x70; opcode <= 0x73; ++opcode)
			for (unsigned mr = 0xc0; mr <= 0xff; ++mr)
				for (unsigned k = 0; k < sizeof(values); ++k) {
					uint8_t bytes[] = { 0x66,
							    (uint8_t)(0x3f + p),
							    0x0f,
							    (uint8_t)opcode,
							    (uint8_t)mr,
							    values[k] };
					if (!p)
						bytes[1] = 0x66;
					const uint8_t *start = bytes + !p;
					const size_t length =
						sizeof(bytes) - !p;
					if (!compare(handles, start, length,
						     mr ^ values[k]) ||
					    !compare(handles, start, length - 1,
						     values[k]))
						return false;
				}
	return true;
}

static bool check_legacy_vectors(csh handles[2], cs_mode mode)
{
	for (unsigned prefix = 0; prefix <= (mode == CS_MODE_64 ? 16u : 0u);
	     ++prefix)
		for (unsigned opcode = 0; opcode <= 0xff; ++opcode)
			for (unsigned mr = 0; mr <= 0xff; ++mr) {
				uint8_t bytes[] = {
					0x66,	     (uint8_t)(0x3f + prefix),
					0x0f,	     (uint8_t)opcode,
					(uint8_t)mr, 0x95,
					0x10,	     0x80,
					0xff,	     0xa5,
					0x0f
				};
				const uint8_t *start = bytes;
				if (!prefix) {
					bytes[1] = 0x66;
					++start;
				}
				const size_t size = sizeof(bytes) - !prefix;
				/* Exercise unprefixed register, memory and truncated
				 * encodings against the ordinary decoder. */
				if (!compare(handles, start + 1, size - 1,
					     mr) ||
				    !compare(handles, start + 1,
					     (mr + opcode) % (3 + !!prefix),
					     0xa5))
					return false;
				if (!compare(handles, start, size,
					     mr ^ opcode) ||
				    !compare(handles, start,
					     (mr + opcode + prefix) % size,
					     0xa5))
					return false;
			}
	return true;
}

static bool check_indexed_memory(csh handles[2], cs_mode mode)
{
	const uint8_t opcodes[] = { 0x88, 0x89, 0x8a, 0x8b, 0x8d };
	for (unsigned p = 0; p <= (mode == CS_MODE_64 ? 16u : 0u); ++p)
		for (unsigned o = 0; o < sizeof(opcodes); ++o)
			for (unsigned mod = 0; mod < 3; ++mod)
				for (unsigned sib = 0; sib < 256; ++sib) {
					uint8_t bytes[] = {
						(uint8_t)(0x3f + p),
						opcodes[o],
						(uint8_t)((mod << 6) |
							  (sib & 0x38) | 4),
						(uint8_t)sib,
						0x80,
						0xff,
						0x7f,
						0x80
					};
					const unsigned disp =
						mod == 2 || (!mod &&
							     (sib & 7) == 5) ?
							4 :
							mod;
					if (!compare(handles, bytes + !p,
						     4 + disp - !p, sib ^ p))
						return false;
				}
	return true;
}

static bool check_push_memory(csh handles[2], cs_mode mode)
{
	for (unsigned p = 0; p <= (mode == CS_MODE_64 ? 16u : 0u); ++p)
		for (unsigned mr = 0; mr < 256; ++mr)
			for (unsigned variant = 0; variant < 4; ++variant) {
				const uint8_t sibs[] = { 0x24, 0x6a, 0x25,
							 0xfe };
				uint8_t bytes[] = { (uint8_t)(0x3f + p),
						    0xff,
						    (uint8_t)mr,
						    sibs[variant],
						    0x80,
						    0x01,
						    0xff,
						    0x80 };
				for (size_t n = 0; n <= sizeof(bytes) - !p; ++n)
					if (!compare(handles, bytes + !p, n,
						     p ^ mr ^ variant))
						return false;
			}
	return true;
}

static bool check_masked_byte_moves(csh handles[2])
{
	static const uint8_t forms[][11] = {
		{ 0x62, 0xf1, 0x7f, 0xc9, 0x6f, 0xc0 },
		{ 0x62, 0xd1, 0x7f, 0x49, 0x6f, 0x57, 1 },
		{ 0x62, 0xa1, 0x7f, 0xa9, 0x6f, 0x5c, 0x19, 2 },
		{ 0x62, 0x91, 0x7f, 0x0f, 0x7f, 0x5c, 0x1a, 4 },
	};
	for (unsigned i = 0; i < sizeof(forms) / sizeof(forms[0]); ++i)
		for (size_t n = 0; n <= sizeof(forms[i]); ++n)
			if (!compare(handles, forms[i], n, i))
				return false;
	return true;
}

static bool check_vex_clear(csh handles[2])
{
	for (unsigned flags = 0; flags < 256; ++flags) {
		uint8_t bytes[] = { 0xc5, (uint8_t)flags, 0x77, 0xc0 };
		for (size_t length = 1; length <= sizeof(bytes); ++length)
			if (!compare(handles, bytes, length, flags))
				return false;
	}
	return true;
}

static bool check_vex_rip_loads(csh handles[2])
{
	const uint32_t edges[] = {
		0,   1,	  9,   10,	   15,	       16,	   127,
		128, 255, 256, 0x7fffffff, 0x80000000, 0xffffff7f, 0xffffffff
	};
	for (unsigned flags = 0; flags < 256; ++flags) {
		for (unsigned n = 0; n < 3; ++n) {
			const uint8_t opcodes[] = { 0x10, 0x28, 0x6f };
			for (unsigned mr = 0; mr < 256; ++mr) {
				const uint32_t disp = edges[(mr + flags + n) %
							    (sizeof(edges) /
							     sizeof(edges[0]))];
				uint8_t bytes[] = { 0xc5,
						    (uint8_t)flags,
						    opcodes[n],
						    (uint8_t)mr,
						    (uint8_t)disp,
						    (uint8_t)(disp >> 8),
						    (uint8_t)(disp >> 16),
						    (uint8_t)(disp >> 24),
						    0x80,
						    0xff };
				if (!compare(handles, bytes, sizeof(bytes),
					     mr ^ flags) ||
				    !compare(handles, bytes,
					     (mr + flags + n) % 9, flags))
					return false;
			}
		}
	}
	return true;
}

static bool check_rex_stack(csh handles[2])
{
	for (unsigned rex = 0x40; rex < 0x50; ++rex) {
		for (unsigned op = 0x50; op < 0x60; ++op) {
			uint8_t bytes[] = { (uint8_t)rex, (uint8_t)op, 0xaa,
					    0x55 };
			for (size_t n = 0; n <= sizeof(bytes); ++n)
				if (!compare(handles, bytes, n, rex ^ op))
					return false;
		}
	}
	return true;
}

static bool check_evex_memory_modrm(csh handles[2], uint8_t opcode,
				    unsigned wpp, unsigned ll, unsigned ext)
{
	static const uint32_t displacements[] = {
		0, 1, 0x7f, 0x80, 0xff, 0x80000000, 0x7fffffff, 0xffffffff
	};
	const uint8_t prefix = (uint8_t)(0x7c | ((wpp & 4) << 5) | (wpp & 3));
	for (unsigned mr = 0; mr < 256; ++mr) {
		const unsigned sib = (mr & 7) == 4 && mr < 0xc0;
		uint8_t bytes[11] = { 0x62,   (uint8_t)(ext << 4 | 1),
				      prefix, (uint8_t)(ll << 5 | 8),
				      opcode, (uint8_t)mr,
				      0x24 };
		const uint32_t value =
			displacements[(mr + ext) % ARR_SIZE(displacements)];
		for (unsigned n = 0; n < 4; ++n)
			bytes[6 + sib + n] = (uint8_t)(value >> (8 * n));
		if (!compare(handles, bytes, sizeof(bytes), mr + ext) ||
		    !compare(handles, bytes, (mr + ext) % sizeof(bytes), ll))
			return false;
	}
	return true;
}

static bool check_evex_vsib(csh handles[2])
{
	/* A scatter source can alias its VSIB index, unlike a gather
	 * destination. Exercise the no-base fallback and both displacements. */
	static const uint8_t sibs[] = { 0x12, 0x25, 0xa1, 0xfe };
	for (unsigned form = 0; form < 16; ++form) {
		const unsigned opcode =
			(form < 8 ? 0x90 : 0xa0) + ((form >> 1) & 3);
		for (unsigned ll = 0; ll < 4; ++ll) {
			for (unsigned mod = 0; mod < 4; ++mod) {
				for (unsigned i = 0; i < ARR_SIZE(sibs); ++i) {
					const uint8_t bytes[] = {
						0x62,
						i < 2 ? 0xf2 : 0x02,
						0x7d | ((form & 1) << 7),
						(ll << 5) |
							(i < 2 ? 0x0b : 0x07),
						opcode,
						(mod << 6) | 0x14,
						sibs[i],
						0x80,
						0,
						0,
						0x80,
					};
					for (size_t n = 6; n <= sizeof(bytes);
					     ++n)
						if (!compare(handles, bytes, n,
							     n + form))
							return false;
				}
			}
		}
	}
	return true;
}

static bool check_evex_memory_moves(csh handles[2])
{
	static const uint8_t opcodes[][2] = { { 0x6f, 0x7f },
					      { 0x10, 0x11 },
					      { 0x28, 0x29 } };
	for (unsigned kind = 0; kind < ARR_SIZE(opcodes); ++kind)
		for (unsigned wpp = 0; wpp < 8; ++wpp)
			for (unsigned store = 0; store < 2; ++store)
				for (unsigned ll = 0; ll < 4; ++ll)
					for (unsigned ext = 0; ext < 16; ++ext)
						if (!check_evex_memory_modrm(
							    handles,
							    opcodes[kind][store],
							    wpp, ll, ext))
							return false;
	/* A6/A7 and A8/B8 share the addressing rules. Every accepted FMA
	 * reads the old destination. Broadcast changes the disp8 scale.
	 * Include LL, mask and zeroing controls rejected by this reader. */
	static const uint8_t fused[] = { 0xa6, 0xa7, 0xa8, 0xb8 };
	for (unsigned j = 0; j < sizeof(fused); ++j)
		for (unsigned w = 0; w < 2; ++w)
			for (unsigned ctl = 0; ctl < 256; ++ctl) {
				const uint8_t code[] = {
					0x62,	      0x02,	w ? 0x85 : 0x05,
					(uint8_t)ctl, fused[j], 0x44,
					0x8b,	      0x80
				};
				for (unsigned n = 5; n <= sizeof(code); ++n)
					if (!compare(handles, code, n, ctl))
						return false;
			}
	/* Masked stores decorate the memory operand. Only merge loads read
	 * the old vector. Include reserved zeroing stores and short SIBs. */
	for (unsigned op = 0x10; op <= 0x11; ++op)
		for (unsigned w = 0; w < 2; ++w)
			for (unsigned control = 0; control < 256; ++control) {
				const uint8_t data[] = { 0x62,
							 0x01,
							 w ? 0xfd : 0x7c,
							 (uint8_t)control,
							 (uint8_t)op,
							 0x44,
							 0x8b,
							 0x80 };
				for (unsigned n = 5; n <= sizeof(data); ++n)
					if (!compare(handles, data, n, control))
						return false;
			}
	/* Sweep reserved fields, masks, W, map and both neighboring opcodes. */
	uint8_t bytes[] = { 0x62, 0xf1, 0xfe, 0x48, 0x6f, 0x58, 0x80 };
	for (unsigned kind = 0; kind < ARR_SIZE(opcodes); ++kind) {
		bytes[2] = kind == 0 ? 0xfe : 0x7c;
		bytes[4] = opcodes[kind][0];
		for (unsigned field = 1; field <= 4; ++field) {
			const uint8_t save = bytes[field];
			for (unsigned value = 0; value < 256; ++value) {
				bytes[field] = (uint8_t)value;
				if (!compare(handles, bytes, sizeof(bytes),
					     value))
					return false;
			}
			bytes[field] = save;
		}
	}
	return true;
}

/* Compare partial records as well as complete instructions. VEX disp8 is
 * unscaled, EVEX disp8 uses the element width, and disp32 never scales. */
static bool check_amd64_scalar_output(csh handles[2])
{
	static const struct {
		uint8_t size, bytes[11];
	} cases[] = {
		{ 5, { 0xf3, 0x45, 0x0f, 0x59, 0xd1 } },
		{ 5, { 0xf2, 0x45, 0x0f, 0x12, 0xd1 } },
		{ 4, { 0xf3, 0x0f, 0x7e, 0xc7 } },
		{ 4, { 0xc5, 0xfb, 0x59, 0xc9 } },
		{ 5, { 0xc4, 0x01, 0x42, 0x5d, 0xc4 } },
		{ 4, { 0xc5, 0xfa, 0x7e, 0xc8 } },
		{ 4, { 0xc5, 0xf7, 0xd0, 0xc5 } },
		{ 6, { 0xc4, 0x03, 0x7d, 0x04, 0xc5, 0xff } },
		{ 6, { 0xc4, 0xe3, 0x79, 0x05, 0xc5, 0x0a } },
		{ 6, { 0xc5, 0xfb, 0x12, 0x44, 0x8b, 0x80 } },
		{ 6, { 0xc4, 0x01, 0x7b, 0x11, 0x45, 8 } },
		{ 9, { 0xc5, 0xfa, 0x10, 0x84, 0x24, 0, 0, 0, 0x80 } },
		{ 9, { 0xc4, 0xe2, 0x79, 0x18, 0x05, 1, 2, 3, 4 } },
		{ 7, { 0xc4, 0x02, 0x7d, 0x19, 0x44, 0x8b, 0x80 } },
		{ 8, { 0x62, 0x02, 0xfd, 0x48, 0x19, 0x44, 0x8b, 0x80 } },
		{ 7, { 0x62, 0xf2, 0x7d, 0x28, 0x18, 0x7b, 0x7f } },
		{ 11,
		  { 0x62, 0x02, 0xfd, 0x48, 0x19, 0x84, 0x8b, 1, 2, 3, 4 } },
		/* 0F 18: plain, RIP-relative, indexed, REX, and group misses. */
		{ 8, { 0x62, 0xf1, 0xff, 0x08, 0x12, 0x44, 0x8b, 0x80 } },
		{ 8, { 0x62, 0xf1, 0xff, 0x48, 0x12, 0x44, 0x8b, 0xff } },
		{ 7, { 0x62, 0xf1, 0x7e, 0x28, 0x12, 0x43, 0x7f } },
		{ 7, { 0x62, 0xf1, 0x7e, 0x48, 0x16, 0x43, 0x81 } },
		{ 8, { 0x62, 0xf2, 0x7d, 0x48, 0x1a, 0x44, 0x8b, 0xff } },
		{ 8, { 0x62, 0xf2, 0xfd, 0x28, 0x1a, 0x44, 0x8b, 0x80 } },
		{ 8, { 0x62, 0xf1, 0x7e, 0xc9, 0x16, 0x44, 0x8b, 0xff } },
		{ 3, { 0x0f, 0x18, 0x00 } },
		{ 7, { 0x0f, 0x18, 0x0d, 0, 0, 0, 0x80 } },
		{ 5, { 0x41, 0x0f, 0x18, 0x53, 0x80 } },
		{ 6, { 0x43, 0x0f, 0x18, 0x5c, 0x8b, 0xff } },
		{ 9, { 0x4f, 0x0f, 0x18, 0x8c, 0x24, 1, 2, 3, 4 } },
		{ 8, { 0x0f, 0x18, 0x0c, 0x8d, 1, 2, 3, 4 } },
		{ 3, { 0x0f, 0x18, 0x20 } },
		{ 3, { 0x0f, 0x18, 0xc8 } },
		/* Reserved vvvv, invalid width, mask and zeroing, ordinary FMA. */
		{ 6, { 0xc4, 0xe3, 0x71, 0x05, 0xc5, 0x0a } },
		{ 5, { 0xc4, 0xe2, 0x79, 0x19, 0x03 } },
		{ 8, { 0x62, 0x02, 0xfd, 0xc9, 0x19, 0x44, 0x8b, 0x80 } },
		{ 7, { 0xc4, 0xe2, 0x75, 0xa8, 0x44, 0x8b, 0x80 } },
	};
	for (unsigned i = 0; i < ARR_SIZE(cases); ++i)
		for (size_t n = 0; n <= cases[i].size; ++n)
			if (!compare(handles, cases[i].bytes, n, 0x55 + i))
				return false;
	return true;
}

static bool check_broadcast(csh handles[2])
{
	static const uint8_t disp[] = { 0, 1, 0x7f, 0x80, 0xff };
	for (unsigned rx = 0; rx < 16; ++rx)
		for (unsigned w = 0; w < 2; ++w)
			for (unsigned ll = 0; ll < 4; ++ll)
				for (unsigned mr = 0; mr < 256; ++mr)
					for (unsigned j = 0; j < sizeof(disp);
					     ++j) {
						const bool sib = (mr & 7) ==
									 4 &&
								 mr < 0xc0;
						uint8_t bytes[] = {
							0x62,
							(uint8_t)(0x02 |
								  rx << 4),
							(uint8_t)(0x7d |
								  w << 7),
							(uint8_t)(8 | ll << 5),
							0x1a,
							(uint8_t)mr,
							0x24,
							0,
							0x55,
							0xaa,
							0xff
						};
						if (sib && j == 0)
							bytes[6] = (uint8_t)mr;
						bytes[6 + sib] = disp[j];
						if (!compare(handles, bytes,
							     sizeof(bytes),
							     mr + j) ||
						    !compare(handles, bytes,
							     (mr + j) % 9,
							     rx + j))
							return false;
					}
	/* Reserved and masked EVEX payloads must fall back to the canonical decoder. */
	uint8_t bytes[] = { 0x62, 0xf2, 0xfd, 0x48, 0x1a, 0x58, 0x80 };
	for (unsigned field = 1; field <= 3; ++field) {
		uint8_t save = bytes[field];
		for (unsigned v = 0; v < 256; ++v) {
			bytes[field] = (uint8_t)v;
			if (!compare(handles, bytes, sizeof(bytes), field + v))
				return false;
		}
		bytes[field] = save;
	}
	return true;
}

static bool check_padding(csh handles[2])
{
	static const uint8_t forms[][9] = { { 0x0f, 0x1f, 0 },
					    { 0x0f, 0x1f, 0x40, 0 },
					    { 0x0f, 0x1f, 0x44, 0, 0 },
					    { 0x0f, 0x1f, 0x80, 0, 0, 0, 0 },
					    { 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0 },
					    { 0x66, 0x90 },
					    { 0x66, 0x0f, 0x1f, 0x44, 0, 0 },
					    { 0x66, 0x0f, 0x1f, 0x84, 0, 0, 0,
					      0, 0 },
					    { 0xf3, 0x0f, 0x1e, 0xfa },
					    { 0xf3, 0x0f, 0x1e, 0xfb } };
	for (unsigned i = 0; i < sizeof(forms) / sizeof(forms[0]); ++i) {
		uint8_t bytes[sizeof(forms[0])];
		for (unsigned j = 0; j < sizeof(bytes); ++j) {
			memcpy(bytes, forms[i], sizeof(bytes));
			for (unsigned value = 0; value < 256; ++value) {
				bytes[j] = (uint8_t)value;
				if (!compare(handles, bytes, sizeof(bytes),
					     value ^ i) ||
				    !compare(handles, bytes, (value + j) % 10,
					     i + j))
					return false;
			}
		}
	}
	return true;
}

/* Exercise loads, stores, R/X/B extension, no base, pseudo indices and
 * truncated displacements against the full callback-configured decoder. */
static bool check_vex_sib_transfers(csh handles[2])
{
	static const uint8_t forms[][3] = {
		{ 0x90, 0x78, 0x24 }, { 0x91, 0xf9, 0xfc },
		{ 0x10, 0x7a, 0x25 }, { 0x11, 0x7b, 0xa4 },
		{ 0x6e, 0x79, 0x53 }, { 0x7e, 0x79, 0x4d },
	};
	for (unsigned i = 0; i < sizeof(forms) / sizeof(forms[0]); ++i) {
		for (unsigned prefix = 2; prefix <= 3; ++prefix) {
			for (unsigned mod = 0; mod < 3; ++mod) {
				uint8_t bytes[10] = { 0xc4, 0xc1, forms[i][1] };
				if (prefix == 2) {
					bytes[0] = 0xc5;
					bytes[1] = 0x80 | forms[i][1];
				}
				bytes[prefix] = forms[i][0];
				bytes[prefix + 1] = (uint8_t)((mod << 6) | 0x1c);
				bytes[prefix + 2] = forms[i][2];
				memset(bytes + prefix + 3, 0x81, 4);
				for (size_t n = 1; n <= prefix + 7; ++n)
					if (!compare(handles, bytes, n, i + mod))
						return false;
			}
		}
	}
	return true;
}

/* Compare every truncated SIB/disp32 tail with the canonical Intel printer.
 * The last two SIBs must still take the no-base and exposed EIZ fallbacks. */
static bool check_vex_indexed_tails(csh handles[2])
{
	static const struct {
		uint8_t size;
		uint8_t bytes[9];
	} cases[] = {
		{ 4, { 0x0f, 0xac, 0xc9, 0x07 } },
		{ 4, { 0x0f, 0xac, 0xc0, 0x00 } },
		{ 4, { 0x0f, 0xa4, 0xc9, 0xff } },
		{ 4, { 0x0f, 0xa4, 0xc9, 0x0a } },
		{ 5, { 0x4c, 0x0f, 0xa4, 0xdf, 0x7f } },
		{ 5, { 0x49, 0x0f, 0xac, 0xc9, 0x07 } },
		{ 5, { 0x44, 0x0f, 0xa4, 0xc7, 0x09 } },
		{ 5, { 0x48, 0x0f, 0xac, 0xc9, 0x01 } },
		{ 3, { 0x0f, 0xad, 0xc9 } },
		{ 3, { 0x0f, 0xa5, 0xd1 } },
		{ 4, { 0x0f, 0xac, 0x01, 0x01 } },
		{ 5, { 0x66, 0x0f, 0xa4, 0xc9, 0x05 } },
		{ 7, { 0xc4, 0xe3, 0x5d, 0x18, 0x24, 0x11, 0x01 } },
		{ 8, { 0xc4, 0x03, 0x05, 0x18, 0x64, 0xa5, 0x80, 0xff } },
		{ 7, { 0xc4, 0x63, 0x7d, 0x19, 0x04, 0x0e, 0xff } },
		{ 7, { 0xc4, 0x63, 0x75, 0x19, 0x04, 0x0e, 0xff } },
		{ 7, { 0xc4, 0xe3, 0x7d, 0x05, 0x45, 0xc0, 0x01 } },
		{ 7, { 0xc4, 0x23, 0x79, 0x04, 0x0c, 0x21, 0x80 } },
		{ 6, { 0xc4, 0xe2, 0xf5, 0xa6, 0x14, 0x0e } },
		{ 7, { 0xc4, 0x02, 0x71, 0xa7, 0x5c, 0x8b, 0x80 } },
		{ 4, { 0xc5, 0xf8, 0x90, 0xf1 } },
		{ 4, { 0xc5, 0xf9, 0x90, 0xc7 } },
		{ 4, { 0xc5, 0x79, 0x90, 0xf1 } },
		{ 4, { 0xc5, 0xf9, 0x91, 0xf1 } },
		{ 6, { 0xc5, 0xff, 0x12, 0x44, 0x8b, 0x80 } },
		{ 7, { 0xc4, 0x81, 0x7a, 0x12, 0x44, 0x8b, 0x80 } },
		{ 7, { 0xc4, 0x81, 0x7e, 0x16, 0x44, 0x8b, 0x80 } },
		{ 7, { 0xc4, 0x81, 0x7f, 0x16, 0x44, 0x8b, 0x80 } },
		{ 5, { 0xc5, 0xfc, 0x11, 0x1c, 0x0e } },
		{ 6, { 0xc5, 0xfd, 0x11, 0x5c, 0x0e, 0x80 } },
		{ 6, { 0xc4, 0x01, 0x7c, 0x10, 0x04, 0x8b } },
		{ 7, { 0xc4, 0xc1, 0x79, 0x11, 0x44, 0x24, 0x7f } },
		{ 5, { 0xc4, 0xc2, 0x7d, 0x1a, 0x00 } },
		{ 7, { 0xc4, 0xa2, 0x7d, 0x1a, 0x54, 0x07, 0x80 } },
		{ 5, { 0xc4, 0xc2, 0x79, 0x1a, 0x00 } },
		{ 6, { 0xc5, 0xd9, 0xdb, 0x64, 0x24, 0x40 } },
		{ 5, { 0xc5, 0xfd, 0x7f, 0x04, 0x08 } },
		{ 6, { 0xc5, 0xfe, 0x7f, 0x54, 0x71, 0x80 } },
		{ 8, { 0xc5, 0xd9, 0x75, 0x15, 0, 0, 0, 0x80 } },
		{ 5, { 0xc5, 0xfa, 0x7e, 0x04, 0xca } },
		{ 9, { 0xc5, 0xf9, 0x7e, 0x84, 0x95, 0xff, 0xff, 0xff, 0xff } },
		{ 9, { 0xc5, 0xfd, 0x6f, 0x04, 0x55, 0x10, 0, 0, 0 } },
		{ 5, { 0xc5, 0xfd, 0x6f, 0x04, 0x60 } },
	};
	for (unsigned i = 0; i < ARR_SIZE(cases); ++i)
		for (size_t n = 1; n <= cases[i].size; ++n)
			if (!compare(handles, cases[i].bytes, n, 0x5a))
				return false;
	return true;
}

static bool check_vex2_base_memory(csh handles[2])
{
	const uint32_t disps[] = { 0,	       1,	  9,	10,
				   0x7f,       0x80,	  0xff, 0x12345678,
				   0x80000000, 0xffffffff };
	static const uint8_t ops[] = { 0x6f, 0x7f, 0xe5, 0xf5,
				       0xfd, 0xfe, 0xef, 0xc6 };
	for (unsigned flags = 0; flags < 256; ++flags) {
		for (unsigned mr = 0; mr < 0xc0; ++mr) {
			for (unsigned i = 0; i < sizeof(ops); ++i) {
				const unsigned op = ops[i];
				uint8_t bytes[] = { 0xc5,
						    (uint8_t)flags,
						    (uint8_t)op,
						    (uint8_t)mr,
						    0,
						    0,
						    0,
						    0,
						    0 };
				unsigned seed = flags + mr + op;
				uint32_t disp =
					disps[seed % (sizeof(disps) /
						      sizeof(disps[0]))];
				for (unsigned j = 0; j < 4; ++j)
					bytes[4 + j] =
						(uint8_t)(disp >> (j * 8));
				if (!compare(handles, bytes, sizeof(bytes),
					     seed) ||
				    !compare(handles, bytes,
					     seed % sizeof(bytes), seed))
					return false;
			}
		}
	}
	return true;
}

static bool check_vex_register_forms(csh handles[2])
{
	static const uint16_t forms[] = { 0x1ef, 0x1d4, 0x1fe, 0x200, 0x2dc,
					  0x2dd, 0x2de, 0x2df, 0x344, 0x30f,
					  0x171, 0x172, 0x173 };
	for (unsigned i = 0; i < sizeof(forms) / sizeof(forms[0]); ++i) {
		for (unsigned n = 0; n < 65536; ++n) {
			unsigned map = forms[i] >> 8;
			uint8_t bytes[] = { 0xc4,
					    (uint8_t)((n & 0xe0) | map),
					    (uint8_t)((n >> 6 & 0xfc) | 1),
					    (uint8_t)forms[i],
					    (uint8_t)(0xc0 |
						      ((n >> 10) ^ n) % 64),
					    (uint8_t)(n >> 8) };
			if (!compare(handles, bytes, sizeof(bytes), n) ||
			    !compare(handles, bytes, n % sizeof(bytes), n))
				return false;
			if (map == 1) {
				bytes[1] = 0xc5;
				if (!compare(handles, bytes + 1,
					     sizeof(bytes) - 1, n))
					return false;
			}
		}
	}
	return true;
}

static bool check_alu_immediates(csh handles[2], cs_mode mode)
{
	static const uint32_t edges[] = { 0,	      9,	  10,
					  0x7f,	      0x80,	  0xff,
					  0x100,      0x7fffffff, 0x80000000,
					  0xffff0000, 0xffffff7f, 0xfffffff6,
					  0xffffffff };
	for (unsigned p = 0; p <= (mode == CS_MODE_64 ? 16u : 0u); ++p) {
		for (unsigned mr = 0; mr < 256; ++mr) {
			for (unsigned j = 0; j < 32; ++j) {
				uint32_t v =
					j < sizeof(edges) / sizeof(edges[0]) ?
						edges[j] :
						(uint32_t)(j * 256 + mr) *
							UINT32_C(2654435761);
				uint8_t b[] = {
					(uint8_t)(0x3f + p), 0x81,
					(uint8_t)mr,	     (uint8_t)v,
					(uint8_t)(v >> 8),   (uint8_t)(v >> 16),
					(uint8_t)(v >> 24)
				};
				if (!compare(handles, b + !p, sizeof(b) - !p,
					     mr + j) ||
				    !compare(handles, b + !p,
					     (mr + j) % (sizeof(b) - !p), v))
					return false;
			}
		}
	}
	return true;
}

static bool check_indirect_memory(csh handles[2], cs_mode mode)
{
	for (unsigned prefix = 0; prefix < (mode == CS_MODE_64 ? 17u : 1u);
	     ++prefix) {
		for (unsigned mr = 0; mr < 256; ++mr) {
			const unsigned variants =
				mr < 0xc0 && (mr & 7) == 4 ? 256u : 1u;
			for (unsigned sib = 0; sib < variants; ++sib) {
				uint8_t code[] = { (uint8_t)(0x3f + prefix),
						   0xff,
						   (uint8_t)mr,
						   (uint8_t)sib,
						   0xff,
						   0xff,
						   0xff,
						   0x80 };
				const uint8_t *start = code + !prefix;
				const size_t length = sizeof(code) - !prefix;
				for (size_t n = 1; n <= length; ++n)
					if (!compare(handles, start, n,
						     mr + sib + prefix))
						return false;
			}
		}
	}
	return true;
}

static bool check_pe32_simd(csh handles[2])
{
	/* Absolute, stack and indexed operands occur in i386 libjpeg-turbo.
	 * Compare the entire record and cursor at each truncation boundary. */
	static const struct {
		uint8_t size;
		uint8_t bytes[15];
	} forms[] = {
		{ 8, { 0x66, 0x0f, 0xf5, 0x05, 0xfe, 0xff, 0xff, 0xff } },
		{ 6, { 0x66, 0x0f, 0x7f, 0x44, 0x24, 0x80 } },
		{ 8, { 0xf3, 0x0f, 0x6f, 0x85, 0x80, 0xff, 0xff, 0xff } },
		{ 6, { 0x66, 0x0f, 0xf5, 0x44, 0x58, 0x7f } },
		{ 5, { 0x66, 0x0f, 0x70, 0xc8, 0xff } },
		{ 5, { 0xf2, 0x0f, 0x70, 0xdf, 0xff } }, /* PSHUFLW with unsigned imm8 */
		{ 7, { 0xf3, 0x0f, 0x70, 0x44, 0x88, 0x80, 0x10 } }, /* PSHUFHW with SIB */
		{ 3, { 0x0f, 0x58, 0xc1 } }, /* ADDPS register pair */
		{ 3, { 0x0f, 0x11, 0xcf } }, /* MOVUPS reversed register pair */
		{ 5, { 0x0f, 0x59, 0x44, 0x8b, 0x80 } }, /* MULPS indexed */
		{ 4, { 0x0f, 0xc6, 0xd1, 0xff } }, /* SHUFPS register, imm8 */
		{ 6, { 0x0f, 0xc6, 0x44, 0x24, 0x80, 0xff } }, /* SHUFPS stack, imm8 */
		{ 9, { 0x0f, 0xc6, 0x04, 0x8d, 0, 0, 0, 0x80, 1 } }, /* SIB without base */
		{ 4, { 0x66, 0x0f, 0x58, 0xc1 } }, /* ADDPD register pair */
		{ 3, { 0x0f, 0x1f, 0x00 } }, /* NOP, not a vector */
		{ 4, { 0x66, 0x0f, 0x1f, 0x00 } }, /* Prefixed NOP */
		{ 7, { 0x0f, 0x28, 0x05, 0, 0, 0, 0x80 } }, /* MOVAPS absolute */
		{ 6, { 0xf2, 0x0f, 0x10, 0x44, 0x95, 0x80 } }, /* MOVSD indexed load */
		{ 6, { 0xc5, 0xfd, 0x6f, 0x54, 0x88, 0x80 } }, /* VMOVDQA SIB with disp8 */
		{ 8, { 0xc5, 0xfe, 0x7f, 0x0d, 0, 0, 0, 0x80 } }, /* VMOVDQU absolute store */
		{ 5, { 0xc5, 0xed, 0x75, 0x04, 0x24 } }, /* VPCMPEQW with ESP base */
		{ 6, { 0xc5, 0xf9, 0x6e, 0x44, 0x88, 0x80 } }, /* VMOVD indexed load */
		{ 4, { 0xc5, 0xf9, 0x7e, 0x08 } }, /* VMOVD base store */
		{ 4, { 0xc5, 0xf9, 0xd6, 0x08 } }, /* VMOVQ base store */
		{ 8, { 0xc5, 0xfa, 0x7e, 0x05, 0, 0, 0, 0x80 } }, /* VMOVQ absolute load */
		{ 7, { 0xc4, 0xe2, 0x7d, 0x30, 0x44, 0x88, 0x80 } }, /* VPMOVZXBW indexed */
		{ 9, { 0xc4, 0xe2, 0x79, 0x22, 0x05, 0, 0, 0, 0x80 } }, /* VPMOVSXBQ absolute */
		{ 5, { 0x0f, 0x16, 0x44, 0x88, 0x80 } }, /* MOVHPS indexed */
		{ 7, { 0x0f, 0x13, 0x05, 0, 0, 0, 0x80 } }, /* MOVLPS absolute store */
		{ 8, { 0x0f, 0x17, 0x84, 0x95, 0xff, 0xff, 0xff, 0xff } }, /* MOVHPS SIB store */
		{ 6, { 0x66, 0x0f, 0x13, 0x44, 0x88, 0x80 } }, /* MOVLPD store */
		{ 5, { 0x66, 0x0f, 0x7e, 0x40, 0x80 } }, /* MOVD store */
		{ 3, { 0x0f, 0x16, 0xc0 } }, /* MOVLHPS same register */
		{ 3, { 0x0f, 0x12, 0xc5 } }, /* MOVHLPS */
		{ 3, { 0x0f, 0x16, 0xc4 } }, /* MOVLHPS */
		{ 4, { 0x66, 0x0f, 0x12, 0xc5 } }, /* MOVLPD requires memory */
		{ 4, { 0x66, 0x0f, 0x16, 0xc4 } }, /* MOVHPD requires memory */
		{ 5, { 0x66, 0x0f, 0x71, 0xe7, 0x00 } }, /* PSRAW XMM7 */
		{ 5, { 0x66, 0x0f, 0x72, 0xe0, 0xff } }, /* PSRAD unsigned imm8 */
		{ 5, { 0x66, 0x0f, 0x73, 0xf9, 0x10 } }, /* PSLLDQ XMM1 */
		{ 3, { 0x0f, 0x6f, 0xcb } }, /* MOVQ MMX register */
		{ 5, { 0x0f, 0x7f, 0x44, 0x88, 0xf0 } }, /* MOVQ MMX indexed store */
		{ 7, { 0x0f, 0x60, 0x05, 0, 0, 0, 0x80 } }, /* PUNPCKLBW MMX absolute */
		{ 5, { 0xc4, 0xe2, 0x7d, 0x1d, 0xd4 } }, /* VPABSW YMM register */
		{ 3, { 0xc5, 0xf8, 0x77 } }, /* VZEROUPPER */
		{ 3, { 0xc5, 0xfc, 0x77 } }, /* VZEROALL */
		{ 8, { 0xc4, 0xe3, 0x7d, 0x38, 0x44, 0x88, 0x80, 1 } }, /* VINSERTI128 indexed */
		{ 8, { 0xc4, 0xe3, 0x7d, 0x39, 0x44, 0x88, 0x80, 0xff } }, /* VEXTRACTI128 indexed */
		{ 10, { 0xc4, 0xe3, 0x7d, 0x19, 0x05, 0, 0, 0, 0x80, 0x80 } }, /* VEXTRACTF128 absolute */
		{ 6, { 0xc4, 0xe2, 0x7d, 0x5a, 0x04, 0x24 } }, /* VBROADCASTI128 with ESP base */
		{ 7, { 0xc4, 0xe2, 0x79, 0x79, 0x54, 0x95, 0x80 } }, /* VPBROADCASTW indexed */
		{ 5, { 0x0f, 0xb6, 0x44, 0x88, 0x80 } }, /* MOVZBL indexed */
		{ 7, { 0x0f, 0xbf, 0x05, 0, 0, 0, 0x80 } }, /* MOVSWL absolute */
		{ 5, { 0x66, 0x0f, 0x71, 0xf0, 0x10 } },
		{ 5, { 0x66, 0x0f, 0x73, 0xfb, 0x04 } },
		{ 5, { 0x66, 0x0f, 0x71, 0xc0, 0x02 } }, /* Reserved /0 */
	};
	for (size_t i = 0; i < ARR_SIZE(forms); ++i)
		for (size_t n = 0; n <= forms[i].size; ++n)
			if (!compare_at(handles, forms[i].bytes, n, 0xa5 + (unsigned)i,
					UINT64_C(0xfffffffe)))
				return false;
	return true;
}

static bool check_absolute_addresses32(csh handles[2])
{
	static const uint32_t addresses[] = {
		0, 9, 10, 0x502dc4, 0x7fffffff, 0x80000000u, UINT32_MAX
	};
	/* No ModR/M: high moffs32 addresses must not be sign-extended.
	 * Include the adjacent accumulator TEST and byte MOV immediate forms. */
	static const uint8_t direct[] = { 0xa0, 0xa1, 0xa2, 0xa3, 0xa8,
					  0xa9, 0xb0, 0xb4, 0xb7 };
	for (size_t op = 0; op < ARR_SIZE(direct); ++op) {
		for (size_t i = 0; i < ARR_SIZE(addresses); ++i) {
			uint32_t v = addresses[i];
			const uint8_t code[] = { direct[op], (uint8_t)v,
						 (uint8_t)(v >> 8),
						 (uint8_t)(v >> 16),
						 (uint8_t)(v >> 24) };
			for (size_t n = 1; n <= sizeof(code); ++n)
				if (!compare(handles, code, n,
					     (unsigned)(op + i)))
					return false;
		}
	}
	static const uint8_t opcodes[] = { 0x00, 0x03, 0x38, 0x3b, 0x84, 0x89,
					   0x8b, 0x8d, 0xc6, 0xc7, 0xff };
	for (unsigned op = 0; op < sizeof(opcodes); ++op) {
		for (unsigned group = 0; group < 8; ++group) {
			for (unsigned i = 0;
			     i < sizeof(addresses) / sizeof(addresses[0]);
			     ++i) {
				const uint32_t address = addresses[i];
				const uint8_t code[] = {
					opcodes[op],
					(uint8_t)((group << 3) | 5),
					(uint8_t)address,
					(uint8_t)(address >> 8),
					(uint8_t)(address >> 16),
					(uint8_t)(address >> 24),
					0xff,
					0xfe,
					0xfd,
					0xfc
				};
				for (size_t len = 1; len <= sizeof(code); ++len)
					if (!compare(handles, code, len,
						     group + i + op))
						return false;
			}
		}
	}
	return true;
}

/* Segment, ModR/M, SIB and truncation are compared against the ordinary
 * decoder, including the complete public detail and reused output record. */
static bool check_vex_register_immediates(csh handles[2], cs_mode mode)
{
	const uint8_t opcodes[] = { 0x00, 0x01, 0x14, 0x15, 0x16, 0x17,
				    0x18, 0x19, 0x38, 0x39, 0xf0 };
	for (unsigned i = 0; i < sizeof(opcodes); ++i) {
		for (unsigned bits = 0; bits < 256; ++bits) {
			const unsigned ext =
				mode == CS_MODE_32 ? 7 : (bits >> 1) & 7;
			uint8_t code[] = { 0xc4,
					   (uint8_t)(ext << 5 | 3),
					   (uint8_t)bits,
					   opcodes[i],
					   (uint8_t)(0xc0 | ((bits ^ i) & 63)),
					   (uint8_t)(bits * 37) };
			if (!compare(handles, code, sizeof(code), bits) ||
			    !compare(handles, code, sizeof(code) - 1, i))
				return false;
		}
	}
	return true;
}

static bool check_vex32_register_moves(csh handles[2])
{
	for (unsigned flags = 0; flags < 256; ++flags)
		for (unsigned mr = 0xc0; mr <= 0xff; ++mr)
			for (unsigned op = 0x6f; op <= 0x7f; op += 0x10) {
				const uint8_t bytes[] = { 0xc5, (uint8_t)flags,
							  (uint8_t)op,
							  (uint8_t)mr };
				for (size_t n = 1; n <= sizeof(bytes); ++n)
					if (!compare(handles, bytes, n,
						     mr + flags))
						return false;
			}
	return true;
}

static bool check_segment_lea32(csh handles[2])
{
	const uint8_t prefixes[] = { 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65 };
	for (unsigned p = 0; p < sizeof(prefixes); ++p)
		for (unsigned mr = 0; mr < 256; ++mr)
			for (unsigned sib = 0; sib < ((mr & 7) == 4 ? 256u : 1u); ++sib) {
				uint8_t code[] = { prefixes[p], 0x8d, mr, sib,
						   0x80, 0xff, 0xff, 0xff };
				if (!compare(handles, code, sizeof(code), mr ^ sib))
					return false;
				if ((mr & 0x38) == 0)
					for (size_t len = 1; len < sizeof(code); ++len)
						if (!compare(handles, code, len, mr ^ sib))
							return false;
			}
	return true;
}

static bool check_memory_flag_immediates(csh handles[2], cs_mode mode)
{
	const uint8_t values[] = { 0, 9, 10, 0x7f, 0x80, 0xff };
	const uint8_t sibs[] = { 0x24, 0x08, 0x4d, 0xa5, 0xfc, 0xff };
	const uint8_t opcodes[] = { 0x80, 0x81, 0x82, 0x83, 0xf6, 0xf7 };
	for (unsigned prefix = 0; prefix < (mode == CS_MODE_64 ? 17u : 1u);
	     ++prefix) {
		for (unsigned index = 0; index < sizeof(opcodes); ++index) {
			const unsigned opcode = opcodes[index];
			for (unsigned mr = 0; mr <= 0xff; ++mr) {
				if ((mr & 0x30) != (opcode >= 0xf6 ? 0 : 0x30))
					continue;
				for (unsigned n = 0; n < sizeof(values); ++n) {
					uint8_t code[12];
					memset(code, values[n], sizeof(code));
					code[0] = (uint8_t)(0x3f + prefix);
					code[1] = (uint8_t)opcode;
					code[2] = (uint8_t)mr;
					if ((mr & 7) == 4)
						code[3] = sibs[n];
					const uint8_t *start = code + !prefix;
					for (size_t length = 1;
					     length <= sizeof(code) - !prefix;
					     ++length)
						if (!compare(handles, start,
							     length,
							     prefix + mr + n))
							return false;
				}
			}
		}
	}
	return true;
}

static bool check_alu_memory(csh handles[2], cs_mode mode)
{
	const unsigned prefixes = mode == CS_MODE_64 ? 17 : 1;
	for (unsigned p = 0; p < prefixes; ++p) {
		for (unsigned n = 0; n < 34; ++n) {
			const unsigned opcode = n < 32 ? ((n >> 2) << 3) |
								 (n & 3) :
							 0x84 + n - 32;
			for (unsigned mr = 0; mr < 0xc0; ++mr) {
				uint32_t value = (uint32_t)(n * 256 + mr + p) *
						 UINT32_C(2654435761);
				uint8_t b[] = { (uint8_t)(0x3f + p),
						(uint8_t)opcode,
						(uint8_t)mr,
						(uint8_t)value,
						(uint8_t)(value >> 8),
						(uint8_t)(value >> 16),
						(uint8_t)(value >> 24),
						0x80 };
				if ((mr & 7) == 4 && (mr & 8))
					b[3] = 0x24;
				if (!compare(handles, b + !p, sizeof(b) - !p,
					     value) ||
				    !compare(handles, b + !p,
					     (p + mr + n) % (sizeof(b) - !p),
					     value))
					return false;
			}
		}
	}
	return true;
}

static bool check_register_immediates64(csh handles[2])
{
	static const struct {
		uint8_t size;
		uint8_t bytes[6];
	} forms[] = {
		{ 2, { 0xb4, 0x80 } }, /* AH */
		{ 3, { 0x40, 0xb4, 0x80 } }, /* SPL */
		{ 3, { 0x41, 0xb0, 0xff } }, /* R8B */
		{ 4, { 0x41, 0x80, 0xfc, 0x80 } }, /* CMP R12B */
		{ 4, { 0x41, 0xf6, 0xc7, 0xff } }, /* TEST R15B */
		{ 3, { 0x41, 0x04, 0xff } }, /* ADD AL */
		{ 3, { 0x49, 0xa8, 0x80 } }, /* TEST AL */
		{ 6, { 0x41, 0x3d, 0, 0, 0, 0x80 } }, /* CMP EAX */
		{ 6, { 0x49, 0x3d, 0, 0, 0, 0x80 } }, /* CMP RAX */
		{ 5, { 0xa9, 0xff, 0xff, 0xff, 0xff } }, /* TEST EAX */
		{ 6, { 0x48, 0xa9, 0xff, 0xff, 0xff, 0xff } }, /* TEST RAX */
	};
	for (size_t i = 0; i < ARR_SIZE(forms); ++i)
		for (size_t n = 0; n <= forms[i].size; ++n)
			if (!compare(handles, forms[i].bytes, n,
				     0xa5 + (unsigned)i))
				return false;
	return true;
}

static bool check_legacy_modrm64(csh handles[2])
{
	static const uint8_t ops[] = { 0x63, 0xb6, 0xb7, 0xbe, 0xbf,
				       0xaf, 0x12, 0x13, 0x16, 0x17 };
	for (unsigned prefix = 0; prefix <= 16; ++prefix)
		for (size_t op = 0; op < sizeof(ops); ++op)
			for (unsigned mr = 0; mr < 256; ++mr) {
				uint8_t bytes[10] = { 0 };
				unsigned n = 0;
				if (prefix)
					bytes[n++] = (uint8_t)(0x3f + prefix);
				if (ops[op] != 0x63)
					bytes[n++] = 0x0f;
				bytes[n++] = ops[op];
				bytes[n++] = (uint8_t)mr;
				bytes[n++] = (uint8_t)(mr & 8 ? 0x25 : 0xa3);
				bytes[n++] = 0x80;
				bytes[n++] = 0xfe;
				bytes[n++] = 0xff;
				bytes[n++] = 0xff;
				const unsigned seed =
					prefix + mr + (unsigned)op;
				if (!compare(handles, bytes, n, seed) ||
				    !compare(handles, bytes, seed % n + 1,
					     seed))
					return false;
			}
	return true;
}

static bool check_group3_registers32(csh handles[2])
{
	for (unsigned op = 0xf6; op <= 0xf7; ++op) {
		for (unsigned mr = 0xd0; mr <= 0xff; ++mr) {
			const uint8_t bytes[] = { (uint8_t)op, (uint8_t)mr };
			if (!compare(handles, bytes, sizeof(bytes), mr))
				return false;
		}
	}
	return true;
}

static bool check_escaped_gpr32(csh handles[2])
{
	/* Include both operand orders, implicit flag effects and the adjacent
	 * unsupported opcodes. An incomplete ModR/M must use the ordinary path. */
	static const uint8_t opcodes[] = {
		0x02, 0x03, 0x19, 0x40, 0x44, 0x4f, 0x7e, 0x7f,
		0xa3, 0xab, 0xaf, 0xb1, 0xb3, 0xb9, 0xbb, 0xbc, 0xc1
	};
	for (size_t i = 0; i < sizeof(opcodes); ++i) {
		for (unsigned mr = 0xc0; mr < 0x100; ++mr) {
			const uint8_t code[] = { 0x0f, opcodes[i], (uint8_t)mr };
			if (!compare(handles, code, sizeof(code), mr))
				return false;
		}
		const uint8_t prefix[] = { 0x0f, opcodes[i] };
		if (!compare(handles, prefix, sizeof(prefix), opcodes[i]))
			return false;
	}
	return true;
}

static bool check_extend32(csh handles[2])
{
	for (unsigned op = 0xb6; op <= 0xbf; ++op) {
		if ((op & 0xf6) != 0xb6)
			continue;
		for (unsigned mr = 0; mr <= 0xff; ++mr) {
			for (unsigned sib = 0; sib < 256;
			     sib += (mr & 7) == 4 ? 1 : 256) {
				const uint8_t b[] = { 0x0f,	   (uint8_t)op,
						      (uint8_t)mr, (uint8_t)sib,
						      0x80,	   0x12,
						      0xf1,	   0xc7 };
				unsigned seed = op + mr + sib;
				if (!compare(handles, b, sizeof(b), seed) ||
				    !compare(handles, b, seed % sizeof(b),
					     seed))
					return false;
			}
		}
	}
	return true;
}

static bool check_vex3_rip_arithmetic(csh handles[2])
{
	const uint8_t opcodes[] = { 0x98, 0xa8, 0xb8, 0xfe };
	for (unsigned map = 1; map <= 3; ++map) {
		for (size_t op = 0; op < sizeof(opcodes); ++op) {
			for (unsigned flags = 0; flags < 256; ++flags) {
				const uint8_t b[] = {
					0xc4, (uint8_t)(((flags & 7) << 5) | map),
					(uint8_t)flags, opcodes[op],
					(uint8_t)(((flags & 7) << 3) | 5),
					0xbc, 0x9a, 0x78, 0x80
				};
				if (!compare(handles, b, sizeof(b), flags) ||
				    !compare(handles, b, flags % sizeof(b), map))
					return false;
			}
		}
	}
	return true;
}

static bool check_vex_packed_memory(csh handles[2])
{
	const uint8_t opcodes[] = { 0x10, 0x11, 0x28, 0x29, 0x51, 0x6f, 0x7f };
	const uint8_t modrm[] = {
		0x00, 0x04, 0x05, 0x44, 0x73, 0x84, 0xbc, 0xfd
	};
	const uint8_t sibs[] = { 0x24, 0x25, 0x64, 0xdc };
	for (unsigned i = 0; i < sizeof(opcodes); ++i)
		for (unsigned flags = 0; flags < 256; ++flags)
			for (unsigned m = 0; m < sizeof(modrm); ++m)
				for (unsigned s = 0;
				     s <
				     ((modrm[m] & 7) == 4 ? sizeof(sibs) : 1);
				     ++s) {
					uint8_t code[] = {
						0xc5,	    (uint8_t)flags,
						opcodes[i], modrm[m],
						sibs[s],    0xff,
						0xff,	    0xff,
						0x80
					};
					for (unsigned length = 1;
					     length <= sizeof(code); ++length)
						if (!compare(handles, code,
							     length,
							     flags + s +
								     length))
							return false;
				}
	return true;
}

static bool check_sse_base_memory(csh handles[2])
{
	const uint8_t opcodes[] = { 0x10, 0x11, 0x12, 0x16,
				    0x28, 0x29, 0x58, 0x59 };
	const uint8_t sibs[] = { 0x24, 0x25, 0x64, 0xdc };
	for (unsigned i = 0; i < sizeof(opcodes); ++i) {
		for (unsigned prefix = 0; prefix <= 16; ++prefix) {
			const unsigned skip = !prefix;
			for (unsigned mr = 0; mr < 0xc0; ++mr) {
				const bool sib = (mr & 7) == 4;
				for (unsigned j = 0;
				     j < (sib ? sizeof(sibs) : 1); ++j) {
					uint8_t code[] = { (uint8_t)(0x3f +
								     prefix),
							   0x0f,
							   opcodes[i],
							   (uint8_t)mr,
							   0xff,
							   0xff,
							   0xff,
							   0x80,
							   0x80 };
					if (sib)
						code[4] = sibs[j];
					for (unsigned len = 1;
					     len <= sizeof(code) - skip; ++len)
						if (!compare(handles,
							     code + skip, len,
							     mr + j + len))
							return false;
				}
			}
		}
	}
	return true;
}

static bool check_sse_rip_memory(csh handles[2])
{
	const uint8_t opcodes[] = { 0x10, 0x11, 0x12, 0x16,
				    0x28, 0x29, 0x58, 0x59 };
	const uint32_t values[] = { 0,		 9,	      10,
				    127,	 128,	      0xffffffffu,
				    0xffffff80u, 0x80000000u, 0x7fffffffu };
	for (unsigned prefix = 0; prefix <= 16; ++prefix) {
		for (unsigned i = 0; i < sizeof(opcodes); ++i) {
			for (unsigned field = 0; field < 8; ++field) {
				uint8_t bytes[] = {
					prefix ? (uint8_t)(0x3f + prefix) : 0,
					0x0f,
					opcodes[i],
					(uint8_t)((field << 3) | 5),
					0,
					0,
					0,
					0
				};
				const unsigned skip = !prefix;
				for (unsigned n = 0;
				     n < sizeof(values) / sizeof(values[0]);
				     ++n) {
					for (unsigned k = 0; k < 4; ++k)
						bytes[4 + k] =
							(uint8_t)(values[n] >>
								  (8 * k));
					for (unsigned len =
						     n ? sizeof(bytes) - skip :
							 1;
					     len <= sizeof(bytes) - skip; ++len)
						if (!compare(handles,
							     bytes + skip, len,
							     n + field))
							return false;
				}
			}
		}
	}
	return true;
}

static bool check_mov_memory_immediates(csh handles[2], cs_mode mode)
{
	static const uint32_t values[] = { 0,	       1,	  9,
					   10,	       0x7f,	  0x80,
					   0xff,       0x100,	  0x7fffffff,
					   0x80000000, 0xffffffff };
	uint8_t bytes[15];
	for (unsigned prefix = 0; prefix < (mode == CS_MODE_64 ? 17u : 1u);
	     ++prefix) {
		unsigned lead = prefix != 0;
		bytes[0] = (uint8_t)(0x3f + prefix);
		for (unsigned opcode = 0xc6; opcode <= 0xc7; ++opcode) {
			bytes[lead] = (uint8_t)opcode;
			for (unsigned mr = 0; mr < 256; ++mr) {
				bytes[lead + 1] = (uint8_t)mr;
				bool sib = mr < 0xc0 && (mr & 7) == 4;
				for (unsigned sb = 0; sb < (sib ? 256u : 1u);
				     ++sb) {
					unsigned offset = lead + 2;
					if (sib)
						bytes[offset++] = (uint8_t)sb;
					unsigned mod = mr >> 6;
					unsigned disp =
						mod == 1 ? 1 :
						mod == 2 ? 4 :
						mod == 0 && ((mr & 7) == 5 ||
							     (sib &&
							      (sb & 7) == 5)) ?
							   4 :
							   0;
					for (unsigned sample = 0;
					     sample <
					     sizeof(values) / sizeof(values[0]);
					     ++sample) {
						uint32_t displacement = values
							[(sample + 4) %
							 (sizeof(values) /
							  sizeof(values[0]))];
						for (unsigned i = 0; i < disp;
						     ++i)
							bytes[offset + i] =
								(uint8_t)(displacement >>
									  (i *
									   8));
						unsigned imm_offset =
							offset + disp;
						unsigned width =
							opcode == 0xc6 ? 1 : 4;
						for (unsigned i = 0; i < width;
						     ++i)
							bytes[imm_offset + i] =
								(uint8_t)(values[sample] >>
									  (i *
									   8));
						unsigned length =
							imm_offset + width;
						if (!compare(handles, bytes,
							     length,
							     sample ^ mr ^ sb))
							return false;
						if (!sample)
							for (unsigned truncated =
								     1;
							     truncated < length;
							     ++truncated)
								if (!compare(
									    handles,
									    bytes,
									    truncated,
									    mr ^ sb))
									return false;
					}
				}
			}
		}
	}
	/* Every byte value, independently of the addressing and boundary matrix. */
	for (unsigned imm = 0; imm < 256; ++imm) {
		const uint8_t simple[] = { 0xc6, 0x00, (uint8_t)imm };
		if (!compare(handles, simple, sizeof(simple), imm))
			return false;
	}
	return true;
}

static bool check_primary_batches(csh handle)
{
	static const uint8_t code[] = {
		0xb8, 0xc5, 0xfd, 0x6f, 0xc1, /* VEX-looking bytes in a MOV immediate */
		0xc5, 0xfd, 0x6f, 0xc1,
		/* KMOVW to EAX reads K1 for either VEX.B encoding. */
		0xc5, 0xf8, 0x93, 0xc1,
		0xc4, 0xc1, 0x78, 0x93, 0xc1,
		/* RORX with register and SIB+disp8 sources, each followed by imm8. */
		0xc4, 0xe3, 0x7b, 0xf0, 0xc8, 0x08,
		0xc4, 0xe3, 0xfb, 0xf0, 0x44, 0x24, 0x18, 0x20,
		0xc5, 0xfd, 0x6f, 0x84, 0x25, 0, 0, 0, 0,
		0x62, 0xf3, 0x7d, 0x48, 0x44, 0xc1, 0x11, /* VPCLMULQDQ */
		0x0f, 0x10, 0x44, 0x24, 0x08, /* MOVUPS */
		0x48, 0x0f, 0x6e, 0x0b, /* MOVQ mm1, [rbx] */
		0x48, 0x0f, 0x7e, 0x0b, /* MOVQ [rbx], mm1 */
		0x66, 0x44, 0x0f, 0x58, 0xc1, /* ADDPD */
		0xf3, 0x0f, 0x6f, 0x44, 0x24, 0x10, /* MOVDQU */
		0x66, 0x0f, 0xfd, 0xc1, /* PADDW register */
		0x66, 0x0f, 0x73, 0xf8, 0x80, /* PSLLDQ register and imm8 */
		0x66, 0x0f, 0x6f, 0x44, 0x24, 0x80, /* MOVDQA with SIB and disp8 */
		0x66, 0x0f, 0x6f, 0x04, 0x25, 0, 0, 0, 0x80, /* Base-less SIB */
		0xf2, 0x0f, 0x10, 0x45, 0xff, /* MOVSD with disp8 */
		0xf3, 0x0f, 0x2a, 0xc2, /* CVTSI2SS */
		0xf3, 0x0f, 0x1e, 0xfb, /* ENDBR32 */
		0x62, 0xf1, 0x6d, 0x48, 0x73, 0xdb, 0x11, /* VPSRLDQ */
		0x62, 0xf1, 0x6d, 0x48, 0x73, 0xfb, 0xff, /* VPSLLDQ */
		0x62, 0xf1, 0x6d, 0x49, 0x73, 0xfb, 0xff, /* masked group */
		0x62, 0xf2, 0xed, 0x18, 0xa8, 0xd9, /* VFMADD213PD {rn-sae} */
		0x62, 0xf2, 0xed, 0x78, 0xa8, 0xd9, /* VFMADD213PD {rz-sae} */
		0x62, 0xf2, 0xed, 0x19, 0xa8, 0xd9, /* masked register */
		0xf2, 0x44, 0x0f, 0x10, 0xc1, /* MOVSD */
		0xf3, 0x4c, 0x0f, 0x2a, 0xc2, /* CVTSI2SS */
		0x48, 0xf2, 0x0f, 0x11, 0x08, /* REX before repeat prefix */
		0x66, 0x0f, 0x84, 1, 0, 0, 0, /* size-dependent near JE */
		0x62, 0xf1, 0x7c, 0x48, 0x10, 0x44, 0x24, 1, /* VMOVUPS */
		0x62, 0xf1, 0xfd, 0x28, 0x29, 0xc1, /* VMOVAPD */
		0x62, 0xf1, 0xfe, 0x48, 0x6f, 0x44, 0x24, 1, /* VMOVDQU64 */

		0x83, 0x6c, 0x24, 0x08, 0xff, /* SUB dword ptr [esp+8],-1 */
		0x8b, 0x04, 0x2d, 0xc5, 0, 0, 0, /* base-less SIB */
		0x81, 0xf9, 0xc5, 0xfd, 0x77, 0, /* CMP ECX,imm32 */
		0xc5, 0xf8, 0x77, 0x90, 0xc5, 0xf0, 0x77
	};
	if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_OFF) ||
	    cs_option(handle, CS_OPT_TEXT, CS_OPT_OFF))
		return false;
	for (size_t start = 0; start < sizeof(code); ++start) {
		for (size_t n = 0; n <= sizeof(code) - start; ++n) {
			for (size_t cap = 0; cap <= 16; ++cap) {
				uint32_t a[16], b[16];
				memset(a, 0xa5, sizeof(a));
				memcpy(b, a, sizeof(a));
				X86ScanBatchResult x = X86_scanBatch(
					handle, code + start, n, UINT64_MAX - 5, a, cap);
				X86ScanBatchResult y = X86_scanNativeBatch(
					handle, code + start, n, UINT64_MAX - 5, b, cap);
				if (x.bytes != y.bytes || x.count != y.count ||
				    memcmp(a, b, sizeof(a)))
					return false;
			}
		}
	}
	return true;
}

static bool check_evex_immediate_shifts(csh handles[2])
{
	for (unsigned opcode = 0x71; opcode <= 0x73; ++opcode)
		for (unsigned group = 0; group < 8; ++group)
			for (unsigned wl = 0; wl < 8; ++wl)
				for (unsigned pair = 0; pair < 1024; ++pair) {
					const unsigned dst = pair & 31,
						       src = pair >> 5;
					uint8_t code[] = {
						0x62,
						(uint8_t)(0xf1 ^
							  ((src & 24) << 2)),
						(uint8_t)((wl >> 2) << 7 |
							  ((~dst & 15) << 3) |
							  5),
						(uint8_t)((wl & 3) << 5 |
							  ((~dst & 16) >> 1)),
						(uint8_t)opcode,
						(uint8_t)(0xc0 | group << 3 |
							  (src & 7)),
						(uint8_t)(pair * 37)
					};
					if (!compare(handles, code,
						     sizeof(code), pair))
						return false;
					if (pair < 32) {
						// Include opmask, zeroing, broadcast and extended group encodings.
						code[3] |=
							(uint8_t)((pair & 7) |
								  ((pair & 8)
								   << 4) |
								  (pair & 16));
						code[1] ^= (uint8_t)(((pair & 1)
								      << 7) |
								     ((pair & 2)
								      << 3));
						if (!compare(handles, code,
							     sizeof(code),
							     pair) ||
						    !compare(handles, code,
							     pair % sizeof(code),
							     pair))
							return false;
					}
				}
	return true;
}


static bool check_legacy_memory(csh handles[2], uint8_t mandatory)
{
	const uint8_t opcodes[] = { 0x10, 0x11, 0x12, 0x16,
				    0x28, 0x29, 0x58, 0x6f, 0x7f };
	const uint8_t sibs[] = { 0x24, 0x25, 0x64, 0xdc };
	for (unsigned i = 0; i < sizeof(opcodes); ++i) {
		for (unsigned prefix = 0; prefix <= 16; ++prefix) {
			const unsigned skip = !prefix;
			for (unsigned mr = 0; mr < 0xc0; ++mr) {
				const bool sib = (mr & 7) == 4;
				for (unsigned j = 0;
				     j < (sib ? sizeof(sibs) : 1); ++j) {
					uint8_t code[] = { mandatory, (uint8_t)(0x3f +
								     prefix),
							   0x0f,
							   opcodes[i],
							   (uint8_t)mr,
							   0xff,
							   0xff,
							   0xff,
							   0x80,
							   0x80 };
					if (sib)
						code[5] = sibs[j];
					if (skip)
						code[1] = mandatory;
					for (unsigned len = 1;
					     len <= sizeof(code) - skip; ++len)
						if (!compare(handles,
							     code + skip, len,
							     mr + j + len))
							return false;
				}
			}
		}
	}
	return true;
}

static bool check_group1_memory_immediates(csh handles[2])
{
	for (unsigned group = 0; group < 8; ++group) {
		const uint8_t opcodes[] = { 0x80, 0x81, 0x83 };
		for (unsigned i = 0; i < sizeof(opcodes); ++i) {
			uint8_t code[] = { opcodes[i], (uint8_t)(0x44 | group << 3),
					   0x8b, 0xf8, 0x80, 0xff, 0xff, 0xff };
			for (size_t n = 1; n <= sizeof(code); ++n)
				if (!compare(handles, code, n, 0x8000u + group))
					return false;
		}
	}
	return true;
}

/* Compare the public projected writer with the ordinary reader. Empty
 * fragments can still have an immediate or a wrapped branch target. Use
 * a full lookahead as well as the short and truncated inputs. */
static bool check_projected_records(cs_mode mode)
{
	csh handles[2] = { 0 };
	bool ok = false;
	static const uint8_t code[][32] = {
		{ 0xc3 },
		{ 0xc2, 0xff, 0x80 },
		{ 0xcd, 0xff },
		{ 0xca, 0xff, 0xff },
		{ 0xe6, 0xff },
		{ 0x89, 0xc1 },
		{ 0x8b, 0x44, 0x88, 0x80 },
		{ 0x83, 0xc0, 0x80 },
		{ 0x62, 0xf1, 0x74, 0x48, 0x58, 0xc2 },
		{ 0x62, 0xf1, 0x74, 0xc9, 0x58, 0xc2 },
		{ 0x62, 0xf3, 0x75, 0x48, 0x25, 0xc2, 0xff },
		/* EVEX: extended banks, reversed moves, extract, and a
		 * broadcast with compressed disp8. Include reserved vvvv. */
		{ 0x62, 0x03, 0x25, 0x40, 0x44, 0xfb, 0x11 },
		{ 0x62, 0x01, 0xfe, 0x48, 0x7f, 0xfa },
		{ 0x62, 0x03, 0x7d, 0x48, 0x39, 0xfb, 3 },
		{ 0x62, 0x03, 0x75, 0x48, 0x39, 0xfb, 3 },
		{ 0x62, 0x03, 0xfd, 0x48, 0x3b, 0xfb, 0xff },
		{ 0x62, 0x03, 0xfd, 0x40, 0x3b, 0xfb, 0xff },
		{ 0x62, 0x03, 0x7d, 0x28, 0x3b, 0xfb, 0xff },
		{ 0x62, 0xf1, 0xfe, 0x48, 0x6f, 0x04, 0x25, 0x80, 0, 0, 0 },
		{ 0x62, 0xf1, 0xfe, 0x48, 0x7f, 0x84, 0x24, 0x80, 0, 0, 0 },
		{ 0x62, 0xf1, 0xfe, 0xc9, 0x7f, 0x58, 0x80 },
		{ 0x62, 0x72, 0xfd, 0x48, 0x1a, 0x53, 0x80 },
		{ 0x62, 0xf2, 0xfd, 0x48, 0x1a, 0x44, 0x24, 0x7f },
		{ 0x62, 0xf1, 0xfe, 0x48, 0x6f, 0x58, 0x80 },
		{ 0x6a, 0 },
		{ 0x68, 0, 0, 0, 0x80 },
		{ 0x75, 0xfe },
		{ 0xe8, 0x40, 0, 0, 0 },
		{ 0x0f, 0x84, 0, 0, 0, 0x80 },
		{ 0xc5, 0xf8, 0x77 },
		{ 0xc5, 0xf0, 0x77 },
		{ 0xc5, 0xf8, 0x58, 0xc1 },
		{ 0xc5, 0xf8, 0x58, 0x04, 0x24 },
		/* Same opcode and SIB at the other prefix length, C4-only
		 * maps, and a reserved map. Test both sides of the lookahead. */
		{ 0xc4, 0xe1, 0x78, 0x58, 0x04, 0x24 },
		{ 0xc4, 0xe2, 0x65, 0xa8, 0x54, 0x24, 0x80 },
		{ 0xc4, 0xe3, 0x79, 0x0f, 0x54, 0x24, 0x80, 0x07 },
		{ 0xc4, 0xe0, 0x78, 0x58, 0x04, 0x24 }
	};
	cs_opt_mnem ordinary = { X86_INS_UD2, "ud2" };
	for (unsigned side = 0; side < 2; ++side)
		if (cs_open(CS_ARCH_X86, mode, &handles[side]) != CS_ERR_OK ||
		    cs_option(handles[side], CS_OPT_DETAIL, CS_OPT_ON))
			goto done;
	if (cs_option(handles[1], CS_OPT_MNEMONIC, (size_t)&ordinary))
		goto done;
	/* Include ordinary text output and reusing an old detail buffer. */
	for (unsigned pass = 0; pass < 3; ++pass) {
		for (unsigned side = 0; side < 2; ++side)
			if (cs_option(handles[side], CS_OPT_DETAIL,
				      pass == 2 ? CS_OPT_ON : CS_OPT_OFF))
				goto done;
		for (unsigned i = 0; i < ARR_SIZE(code); ++i)
			for (size_t n = 1; n <= sizeof(code[i]); ++n)
				if (!compare_record(handles, code[i], n, 0xa5,
						    UINT64_MAX - 3,
						    pass != 0) ||
				    !compare_record(handles, code[i], n, 0x5a,
						    0x1000, pass != 0))
					goto done;
	}
	/* Replace live hooks after the public iterator has been selected. */
	if (mode == CS_MODE_64) {
		cs_struct *a = (cs_struct *)(uintptr_t)handles[0];
		cs_struct *b = (cs_struct *)(uintptr_t)handles[1];
		PostPrinter_t original = a->post_printer;
		a->post_printer = b->post_printer = custom_postprinter;
		for (unsigned i = 0; i < ARR_SIZE(code); ++i)
			if (code[i][0] == 0x62 &&
			    !compare(handles, code[i], sizeof(code[i]), 0x5a))
				goto done;
		a->post_printer = b->post_printer = original;
		a->insn_id = b->insn_id = custom_id;
		for (unsigned i = 0; i < ARR_SIZE(code); ++i)
			if (code[i][0] == 0x62 &&
			    !compare(handles, code[i], sizeof(code[i]), 0xa5))
				goto done;
	}
	ok = true;
done:
	for (unsigned side = 0; side < 2; ++side)
		if (handles[side])
			cs_close(&handles[side]);
	return ok;
}

static bool check_mode(cs_mode mode)
{
	csh handles[2] = { 0 };
	bool ok = false;
	for (unsigned i = 0; i < 2; ++i)
		if (cs_open(CS_ARCH_X86, mode, &handles[i]) != CS_ERR_OK)
			goto done;
	cs_opt_mnem ordinary = { X86_INS_UD2, "ud2" };
	if (cs_option(handles[1], CS_OPT_MNEMONIC, (size_t)&ordinary))
		goto done;
	for (unsigned detail = 0; detail < 2; ++detail) {
		for (unsigned side = 0; side < 2; ++side)
			if (cs_option(handles[side], CS_OPT_DETAIL,
				      detail ? CS_OPT_ON : CS_OPT_OFF))
				goto done;
		/* A generated text hit bypasses the ordinary iterator. */
		static const uint8_t nop[16] = { 0x90 };
		const uint8_t *cursor = nop;
		size_t left = sizeof(nop);
		uint64_t ip = 0;
		cs_detail storage;
		cs_insn slot = { 0 };
		slot.illegal = true;
		slot.detail = detail ? &storage : NULL;
		if (!private_iter(handles[0], &cursor, &left, &ip, &slot) ||
		    slot.illegal || slot.id != X86_INS_NOP)
			goto done;
		if (!check_branches(handles) || !check_memory(handles, mode) ||
		    !check_lea(handles, mode) ||
		    !check_mov_disp32(handles, mode) ||
		    !check_group1_memory_immediates(handles) ||
		    !check_group1(handles, mode) ||
		    !check_push_immediates(handles) ||
		    !check_shift_immediate(handles, mode) ||
		    !check_mov_imm32(handles, mode) ||
		    !check_sib_base_mov(handles, mode) ||
		    !check_indexed_memory(handles, mode) ||
		    !check_push_memory(handles, mode) ||
		    (mode == CS_MODE_64 &&
		     (!check_vex_rip_loads(handles) ||
		      !check_sse_rip_memory(handles) ||
		      !check_evex_vsib(handles) ||
		      (private_iter == X86_disasmIterText &&
		       (!check_plain_evex_registers(handles) ||
			!check_evex_immediate_shifts(handles) ||
			!check_masked_byte_moves(handles) ||
			!check_vex_clear(handles) ||
			!check_sse_base_memory(handles) ||
			!check_legacy_register_immediates(handles) ||
			!check_legacy_map38_registers(handles) ||
			!check_legacy_memory(handles, 0x66) ||
			!check_legacy_memory(handles, 0xf2) ||
			!check_legacy_memory(handles, 0xf3) ||
			!check_amd64_scalar_output(handles) ||
			!check_vex_sib_transfers(handles) ||
			!check_vex3_rip_arithmetic(handles) ||
			!check_vex_packed_memory(handles))))) ||
		    !check_rex_stack(handles) ||
		    (mode == CS_MODE_64 && !check_broadcast(handles)) ||
		    !check_evex_memory_moves(handles) ||
		    !check_padding(handles) ||
		    (mode == CS_MODE_32 &&
		     (!check_segment_lea32(handles) ||
		      !check_vex32_register_moves(handles) ||
		      !check_memory_flag_immediates(handles, mode))) ||
		    !check_alu_memory(handles, mode) ||
		    !check_vex_register_immediates(handles, mode) ||
		    (mode == CS_MODE_32 && private_iter != X86_disasmIter &&
		     (!check_pe32_simd(handles) ||
		      !check_absolute_addresses32(handles) ||
		      !check_extend32(handles) ||
		      !check_escaped_gpr32(handles) ||
		      !check_group3_registers32(handles))) ||
		    (mode == CS_MODE_64 && private_iter != X86_disasmIter &&
		     (!check_legacy_modrm64(handles) ||
		      !check_register_immediates64(handles))) ||
		    (private_iter != X86_disasmIter &&
		     !check_indirect_memory(handles, mode)) ||
		    !check_alu_immediates(handles, mode) ||
		    !check_legacy_vectors(handles, mode) ||
		    (mode == CS_MODE_32 && private_iter != X86_disasmIter &&
		     (!check_vex2_base_memory(handles) ||
		      !check_vex_indexed_tails(handles))) ||
		    (private_iter != X86_disasmIter &&
		     !check_mov_memory_immediates(handles, mode)) ||
		    !check_vex_register_forms(handles) ||
		    (mode == CS_MODE_64 &&
		     (!check_evex(handles) || !check_evex_extract(handles) ||
		      !check_vex_indexed(handles))))
			goto done;
		for (unsigned op = 0; op < 256; ++op) {
			uint8_t bytes[3] = { 0, (uint8_t)op, 0 };
			if (!compare(handles, bytes + 1, 1, op))
				goto done;
			for (unsigned tail = 0; tail < 256; ++tail) {
				bytes[2] = (uint8_t)tail;
				if (!compare(handles, bytes + 1, 2, op ^ tail))
					goto done;
			}
			if (mode != CS_MODE_64)
				continue;
			for (unsigned rex = 0x40; rex < 0x50; ++rex) {
				bytes[0] = (uint8_t)rex;
				for (unsigned mr = 0xc0; mr < 256; ++mr) {
					bytes[2] = (uint8_t)mr;
					if (!compare(handles, bytes, 3,
						     rex ^ op ^ mr))
						goto done;
				}
			}
		}
	}
	ok = check_callbacks(handles) && check_primary_batches(handles[0]);
done:
	for (unsigned i = 0; i < 2; ++i)
		if (handles[i])
			cs_close(&handles[i]);
	return ok;
}

/* Compare the stored and untouched bytes across private AT&T record and
 * canonical routes, including a detail transition on the same handles. */
static bool check_att_records(cs_mode mode)
{
	struct record_case {
		uint8_t size;
		uint8_t bytes[10];
	};
	static const struct record_case cases32[] = {
		{ 3, { 0x0f, 0x28, 0xc1 } }, /* MOVAPS register pair */
		{ 5, { 0x0f, 0x59, 0x44, 0x8b, 0x80 } }, /* MULPS with indexed memory */
		{ 4, { 0x0f, 0xc6, 0xd1, 0xa5 } }, /* SHUFPS with an immediate */
		{ 4, { 0x66, 0x0f, 0x7c, 0xe1 } }, /* HADDPD */
		{ 6, { 0x66, 0x0f, 0xd0, 0x44, 0x8b, 0x80 } }, /* ADDSUBPD */
		{ 5, { 0x66, 0x0f, 0xc6, 0xd1, 0xff } }, /* SHUFPD */
		{ 6,
		  { 0x66, 0x0f, 0xc6, 0x50, 0x80,
		    3 } }, /* SHUFPD from memory */
		{ 5, { 0x66, 0x0f, 0x74, 0x43, 0x10 } }, /* PCMPEQB */
		{ 5, { 0x66, 0x0f, 0x75, 0x14, 0x24 } }, /* PCMPEQW */
		/* PSHUFD crosses both the decimal and the hex width boundaries. */
		{ 5, { 0x66, 0x0f, 0x70, 0xc8, 9 } },
		{ 5, { 0x66, 0x0f, 0x70, 0xc8, 10 } },
		{ 5, { 0x66, 0x0f, 0x70, 0xf1, 15 } },
		{ 5, { 0x66, 0x0f, 0x70, 0xf1, 16 } },
		{ 7, { 0x66, 0x0f, 0x70, 0x44, 0x24, 0x80, 0xff } },
		{ 8,
		  { 0x66, 0x0f, 0x13, 0x3d, 0, 0, 0,
		    0x80 } }, /* MOVLPD to absolute memory */
		{ 6,
		  { 0x66, 0x0f, 0x16, 0x54, 0x8b,
		    0x80 } }, /* MOVHPD from indexed memory */
		{ 4,
		  { 0x66, 0x0f, 0x29,
		    0xf9 } }, /* MOVAPD register store order */
		{ 4, { 0x66, 0x0f, 0xf6, 0xc1 } }, /* PSADBW register pair */
		{ 4, { 0x66, 0x0f, 0xfc, 0xfe } }, /* PADDB with a read/write destination */
		{ 4, { 0xf3, 0x0f, 0x6f, 0xd7 } }, /* MOVDQU with a write-only destination */
		{ 4, { 0xc5, 0xfd, 0x6f, 0xd7 } }, /* VMOVDQA YMM register pair */
		{ 4, { 0xc5, 0xe9, 0xef, 0xcf } }, /* VPXOR with three XMM registers */
		{ 4, { 0xc5, 0xcd, 0xfc, 0xef } }, /* VPADDB with three YMM registers */
		{ 4, { 0xc5, 0xed, 0x6d, 0xcc } }, /* VPUNPCKHQDQ: long register mnemonic */
		{ 6, { 0x66, 0x0f, 0xd6, 0x4c, 0x50, 0x80 } }, /* MOVQ to indexed memory */
		{ 6, { 0xf3, 0x0f, 0x7e, 0x4c, 0x50, 0x80 } }, /* MOVQ from indexed memory */
		{ 5, { 0xc5, 0xf9, 0x7f, 0x48, 0x80 } }, /* 128-bit VMOVDQA store */
		{ 6, { 0xc5, 0xfd, 0xf6, 0x44, 0x95, 0x80 } }, /* VPSADBW using indexed memory */
		{ 7, { 0xc4, 0xe2, 0x7d, 0x18, 0x44, 0x8b, 0x80 } }, /* VBROADCASTSS */
		{ 6, { 0xc4, 0xe3, 0x6d, 0x38, 0xc1, 0x01 } }, /* VINSERTI128 with a lane immediate */
		{ 6, { 0xf3, 0x0f, 0x6f, 0x44, 0x8b, 0x80 } }, /* Indexed MOVDQU with signed disp8 */
		{ 6, { 0xc5, 0xfd, 0x6f, 0x4c, 0x95, 0x80 } }, /* Indexed YMM load with EBP base */
		{ 2, { 0x8a, 0x00 } }, /* MOVB from a base register */
		{ 4, { 0x88, 0x7c, 0xcb, 0x80 } }, /* High byte register to indexed memory */
		{ 7, { 0x8a, 0x34, 0x55, 0xff, 0xff, 0xff, 0xff } }, /* Index without a base */
		{ 2, { 0x8d, 0xc0 } }, /* LEA rejects a register source */
		{ 4, { 0x8d, 0x7c, 0xcb, 0x80 } }, /* LEA with base, index and disp8 */
		{ 7, { 0x8d, 0x34, 0x55, 0xff, 0xff, 0xff, 0xff } }, /* LEA index without a base */
		{ 2, { 0x89, 0xe5 } }, /* MOVL register pair */
		{ 3, { 0x89, 0x45, 0xfc } }, /* MOVL to base and disp8 */
		{ 4, { 0x8b, 0x44, 0x24, 0xf0 } }, /* MOVL with no SIB index */
		{ 4, { 0x8b, 0x44, 0x85, 0x00 } }, /* MOVL with a SIB index */
		{ 6, { 0x8b, 0x0d, 0, 0, 0, 0x80 } }, /* Absolute disp32 */
		{ 4, { 0x66, 0x8b, 0x45, 0xff } }, /* Operand-size override */
		{ 5, { 0x66, 0x0f, 0x72, 0xf2, 0x0a } }, /* PSLLD immediate */
		{ 5, { 0x66, 0x0f, 0x73, 0xc9, 0x80 } }, /* Reserved shift extension */
		{ 5, { 0xc5, 0xd5, 0x72, 0xe4, 0xff } }, /* VPSRAD YMM with imm8 */
		{ 5, { 0xc5, 0xfd, 0x73, 0xdf, 0x80 } }, /* VPSRLDQ YMM with imm8 */
		{ 2, { 0x75, 0x80 } }, /* JNE rel8 */
		{ 6, { 0x0f, 0x84, 0xe0, 0xff, 0xff, 0xff } }, /* JE rel32 */
		{ 5, { 0xe8, 0x20, 0, 0, 0 } }, /* CALLL rel32 with EIP wrap */
		{ 4, { 0x66, 0xe9, 0x20, 0 } }, /* Operand-size override */
		{ 2, { 0x6a, 0x80 } }, /* PUSHL sign-extended imm8 */
		{ 5, { 0x68, 0, 0, 0, 0x80 } }, /* PUSHL imm32 */
		{ 1, { 0xc3 } }, /* RETL */
		{ 3, { 0xc2, 0xff, 0xff } }, /* RETL with unsigned imm16 */
	};
	static const struct record_case cases64[] = {
		{ 2, { 0x88, 0xe0 } }, /* MOVB with AH */
		{ 3, { 0x40, 0x88, 0xe0 } }, /* REX changes AH to SPL */
		{ 3, { 0x4d, 0x89, 0xc8 } }, /* MOVQ between extended registers */
		{ 3, { 0x48, 0x87, 0xc3 } }, /* XCHGQ operand order */
		{ 7, { 0x48, 0x8d, 0x05, 0, 0, 0, 0x80 } }, /* LEAQ with RIP and disp32 */
		{ 4, { 0x4a, 0x8b, 0x04, 0x64 } }, /* MOVQ with REX.X SIB index */
		{ 4, { 0x48, 0x8b, 0x04, 0x20 } }, /* SIB pseudo-index fallback */
		{ 8, { 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0x80 } }, /* Base-less SIB fallback */
		{ 2, { 0x75, 0x80 } }, /* JNE rel8 */
		{ 6, { 0x0f, 0x84, 0xe0, 0xff, 0xff, 0xff } }, /* JE rel32 */
		{ 5, { 0xe8, 0x20, 0, 0, 0 } }, /* CALLQ with RIP wrap */
		{ 2, { 0xeb, 0xff } }, /* JMP rel8 */
		{ 2, { 0x6a, 0x80 } }, /* PUSHQ sign-extended imm8 */
		{ 5, { 0x68, 0, 0, 0, 0x80 } }, /* PUSHQ sign-extended imm32 */
		{ 1, { 0x50 } }, /* PUSHQ register */
		{ 1, { 0x5f } }, /* POPQ register */
		{ 2, { 0x41, 0x5f } }, /* REX-prefixed POPQ fallback */
		{ 1, { 0xc3 } }, /* RETQ */
		{ 3, { 0xc2, 0xff, 0xff } }, /* RETQ with unsigned imm16 */
		{ 6, { 0x62, 0xf1, 0x7d, 0x48, 0x6f, 0xc8 } }, /* VMOVDQA32 */
		{ 6, { 0x62, 0x51, 0x7d, 0x40, 0xfe, 0xc1 } }, /* VPADDD with extended regs */
		{ 7, { 0x62, 0xf3, 0x7d, 0x48, 0x25, 0xc1, 0x96 } }, /* VPTERNLOGD imm8 */
		{ 5, { 0xc5, 0xfc, 0x10, 0x47, 0x80 } }, /* VEX2 loads with signed disp8 */
		{ 6, { 0xc4, 0x41, 0x7c, 0x11, 0x4d, 0x00 } }, /* VEX3 stores through r13 */
		{ 8, { 0x62, 0xf1, 0x7c, 0x48, 0x10, 0x44, 0x5f, 0x80 } }, /* EVEX compressed disp8 and SIB */
		{ 8, { 0x62, 0x51, 0x7c, 0x48, 0x11, 0x44, 0x24, 0x01 } }, /* EVEX extended vector and base */
		{ 10, { 0x62, 0xf1, 0x7c, 0x48, 0x10, 0x05, 0, 0, 0, 0x80 } }, /* EVEX RIP-relative disp32 */
		{ 8, { 0x62, 0xf1, 0x7c, 0x49, 0x11, 0x44, 0x24, 0x01 } }, /* Masked EVEX memory fallback */
		{ 6, { 0xc4, 0xe2, 0x79, 0x18, 0x04, 0x50 } }, /* VBROADCASTSS with index */
		{ 6, { 0xc5, 0xff, 0x12, 0x44, 0x24, 0x80 } }, /* VMOVDDUP with a YMM destination */
		{ 5, { 0xc5, 0xfa, 0x10, 0x4d, 0x00 } }, /* VMOVSS with a scalar memory source */
		{ 4, { 0x48, 0x83, 0xc4, 0x80 } }, /* Signed ADDQ immediate */
		{ 4, { 0x66, 0x0f, 0x58, 0xc1 } }, /* Legacy ADDPD registers */
		{ 5, { 0xf2, 0x44, 0x0f, 0x10, 0x00 } }, /* Legacy MOVSD load with REX */
		{ 7, { 0x62, 0xf2, 0x7d, 0x48, 0x18, 0x43, 0x80 } }, /* Broadcast with scaled disp8 */
		{ 6, { 0xc4, 0xe3, 0x7d, 0x04, 0xd3, 0xa5 } }, /* VPERMILPS with YMM registers */
		{ 6, { 0xc4, 0x63, 0x79, 0x05, 0xd3, 0xa5 } }, /* VPERMILPD with an extended destination */
		{ 5, { 0xc5, 0xd5, 0x72, 0xe4, 0xff } }, /* VPSRAD with imm8 */
		{ 6, { 0xc4, 0xc1, 0x35, 0x73, 0xdb, 0x80 } }, /* VPSRLDQ with YMM11, YMM9 */
		{ 7, { 0x62, 0x91, 0x6d, 0x40, 0x73, 0xfb, 0x11 } }, /* VPSLLDQ with ZMM27, ZMM18 */
		{ 7, { 0x62, 0xf1, 0x6d, 0x49, 0x72, 0xf3, 0x08 } }, /* Writemask fallback */
		{ 6, { 0xc4, 0xe1, 0x7d, 0x73, 0xcb, 0x01 } }, /* Reserved group */
		{ 5, { 0xc5, 0xfd, 0x73, 0x1b, 0x01 } }, /* Non-register ModR/M */
		{ 4, { 0x49, 0x83, 0xe3, 0xe0 } }, /* Logical ANDQ immediate */
		{ 3, { 0x83, 0xf8, 0xf6 } }, /* Signed CMPL immediate */
		{ 4, { 0x4c, 0x83, 0xd0, 0x7f } }, /* ADCQ with redundant REX.R */
		{ 4, { 0xc5, 0xed, 0xef, 0xd1 } }, /* VEX2 three registers */
		{ 5, { 0xc5, 0xfd, 0x70, 0xd3, 0xe4 } }, /* VEX2 register and control byte */
		{ 7, { 0xc4, 0xe2, 0xe5, 0xa8, 0x54, 0x5f, 0x80 } }, /* VEX3 FMA with indexed source */
		{ 6, { 0x62, 0xf2, 0xed, 0x18, 0xa8, 0xd9 } }, /* EVEX round nearest and SAE */
		{ 6, { 0x62, 0xf2, 0xed, 0x78, 0xa8, 0xd9 } }, /* EVEX round toward zero and SAE */
		{ 6, { 0x62, 0xf1, 0x7d, 0x49, 0x6f, 0xc8 } }, /* Writemask fallback */
		{ 7, { 0x62, 0xf1, 0x7c, 0x48, 0x58, 0x04, 0x24 } }, /* Memory fallback */
	};
	const struct record_case *cases = mode == CS_MODE_64 ? cases64 : cases32;
	const size_t count = mode == CS_MODE_64 ? ARR_SIZE(cases64) : ARR_SIZE(cases32);
	csh handles[2] = { 0 };
	bool ok = false;
	if (cs_open(CS_ARCH_X86, mode, &handles[0]) ||
	    cs_open(CS_ARCH_X86, mode, &handles[1]))
		goto done;
	const cs_err a = cs_option(handles[0], CS_OPT_SYNTAX, CS_OPT_SYNTAX_ATT);
	const cs_err b = cs_option(handles[1], CS_OPT_SYNTAX, CS_OPT_SYNTAX_ATT);
	if (a == CS_ERR_X86_ATT && b == CS_ERR_X86_ATT) {
		ok = true;
		goto done;
	}
	const cs_opt_mnem ordinary = { X86_INS_UD2, "ud2" };
	if (a || b || cs_option(handles[1], CS_OPT_MNEMONIC, (size_t)&ordinary))
		goto done;
	static const cs_opt_value detail[] = { CS_OPT_ON, CS_OPT_OFF, CS_OPT_ON };
	const uint64_t edge = mode == CS_MODE_64 ? UINT64_MAX - 15 :
						 UINT64_C(0xffffffe0);
	for (unsigned phase = 0; phase < ARR_SIZE(detail); ++phase) {
		const cs_opt_value number = phase == 2 ? CS_OPT_ON : CS_OPT_OFF;
		for (unsigned side = 0; side < 2; ++side)
			if (cs_option(handles[side], CS_OPT_DETAIL, detail[phase]) ||
			    cs_option(handles[side], CS_OPT_UNSIGNED, number))
				goto done;
		if (mode == CS_MODE_64 &&
		    (!check_rex_stack(handles) ||
		     (phase == 0 && !check_evex_immediate_shifts(handles))))
			goto done;
		for (unsigned i = 0; i < count; ++i)
			for (size_t length = 0; length <= cases[i].size; ++length)
				if (!compare_at(handles, cases[i].bytes, length,
						0x63 + i, 0x63 + i) ||
				    !compare_at(handles, cases[i].bytes, length,
						0x5a + i, edge + i))
					goto done;
	}
	ok = true;
done:
	for (unsigned side = 0; side < 2; ++side)
		if (handles[side])
			cs_close(&handles[side]);
	return ok;
}

/* Compare both public dialects against the ordinary decoder, including
 * retained detail and truncation before every byte of the address or tail. */
static bool check_legacy16(void)
{
	static const struct {
		uint8_t size;
		uint8_t bytes[9];
	} cases[] = {
		{ 3, { 0x36, 0x88, 0xc7 } },
		{ 5, { 0x26, 0x89, 0x06, 0xff, 0xff } },
		{ 6, { 0x2e, 0x66, 0x8a, 0x16, 0, 0x80 } },
		{ 9, { 0x65, 0x67, 0x8b, 4, 0x25, 0, 0, 0, 0x80 } },
		{ 4, { 0x26, 0x3e, 0x8b, 0x07 } },
		{ 5, { 0x26, 0x66, 0x66, 0x8b, 0x07 } },
		/* Equal address spellings, unsigned moffs vs signed disp16. */
		{ 4, { 0x8a, 6, 0xff, 0xff } },
		{ 3, { 0xa0, 0xff, 0xff } },
		{ 3, { 0xa3, 0, 0 } },
		{ 4, { 0x66, 0xa1, 9, 0 } },
		{ 6, { 0x67, 0xa0, 10, 0, 0, 0 } },
		{ 7, { 0x67, 0x66, 0xa2, 0, 0, 1, 0 } },
		{ 7, { 0x66, 0x67, 0xa1, 0xff, 0xff, 0xff, 0xff } },
		{ 6, { 0x26, 0x66, 0x67, 0xa1, 0, 0 } },
		{ 4, { 0x26, 0xa1, 0, 0x80 } },
		{ 5, { 0x2e, 0x66, 0xa2, 0xf0, 0x7f } },
		{ 6, { 0x67, 0xa3, 0, 0, 0, 0x80 } },
		{ 8, { 0x64, 0x67, 0x66, 0xa1, 0xff, 0xff, 0xff, 0xff } },
		{ 8, { 0x65, 0x66, 0x67, 0xa3, 1, 0, 0, 0 } },
		{ 1, { 0xa4 } },
		{ 1, { 0xa5 } },
		{ 2, { 0xf3, 0xa4 } },
		{ 2, { 0xf3, 0xa5 } },
		{ 2, { 0xf2, 0xa4 } },
		{ 3, { 0xf3, 0x66, 0xa5 } },
		{ 5, { 0xea, 0x1f, 6, 0, 0 } },
		{ 5, { 0x9a, 0xff, 0xff, 1, 0 } },
		{ 8, { 0x66, 0xea, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff } },
		{ 8, { 0x66, 0x9a, 4, 0x10, 0, 0x80, 0xfe, 9 } },
		{ 2, { 0xf6, 0xf5 } },
		{ 3, { 0x66, 0xf6, 0xf5 } },
		{ 2, { 0xf7, 0xe3 } },
		{ 4, { 0xf7, 0x36, 0x10, 0x7c } },
		{ 5, { 0x66, 0xf7, 0x3e, 0, 0x80 } },
		{ 6, { 0x66, 0x67, 0xf7, 0x64, 0x24, 0xf0 } },
		{ 3, { 0x67, 0xf6, 0x33 } },
		{ 4, { 0xf6, 0x16, 0x9, 0 } },
		{ 1, { 0x06 } },
		{ 2, { 0x66, 0x5a } },
		{ 2, { 0x8e, 0xd8 } },
		{ 2, { 0x8e, 0xc8 } },
		{ 2, { 0x8c, 0xc8 } },
		{ 2, { 0x8b, 0x02 } },
		{ 4, { 0x8d, 0xb4, 0, 0x80 } },
		{ 4, { 0x8b, 0x06, 0x80, 0xff } },
		{ 3, { 0x8e, 0x56, 0x80 } },
		{ 7, { 0x26, 0x67, 0x66, 0x89, 0x44, 0x24, 4 } },
		{ 5, { 0x66, 0x67, 0x8b, 0x14, 0xb7 } },
		{ 8, { 0x67, 0x66, 0x8b, 5, 0, 0, 0, 0x80 } },
		{ 9, { 0x67, 0x66, 0x8b, 4, 0x8d, 0, 0, 0, 0x80 } },
		{ 6, { 0x67, 0x66, 0x0f, 0xb6, 4, 0x24 } },
		{ 4, { 0x66, 0x0f, 0xbf, 0xc2 } },
		{ 4, { 0x66, 0x0f, 0xaf, 0xd1 } },
		/* Prefixes change byte offsets even when the operand is 8-bit. */
		{ 2, { 0x00, 0xc1 } },
		{ 3, { 0x66, 0x00, 0xc1 } },
		{ 3, { 0x66, 0xcd, 0x13 } },
		{ 3, { 0x66, 0xe4, 0x70 } },
		{ 3, { 0x66, 0xe0, 0xfe } },
		{ 3, { 0x67, 0x66, 0x57 } },
		{ 4, { 0x26, 0x66, 0x8b, 0xc1 } },
		{ 3, { 0x83, 0xe0, 0xff } },
		{ 3, { 0x83, 0xd0, 0xff } },
		{ 6, { 0x66, 0xb8, 0xff, 0xff, 0xff, 0xff } },
		{ 3, { 0x66, 0xd1, 0xf3 } },
		{ 4, { 0x66, 0xc1, 0xf3, 1 } },
		{ 3, { 0x66, 0x6a, 0x80 } },
		{ 2, { 0xe6, 0x70 } },
		{ 2, { 0xcd, 0x13 } },
		{ 4, { 0x83, 0x66, 0xfe, 0xff } },
		{ 4, { 0xf6, 0x45, 0x30, 4 } },
		{ 9, { 0x66, 0xc7, 6, 0x8d, 0, 0xfe, 0xfe, 0xff, 0 } },
		{ 2, { 0x74, 0xfe } },
		{ 4, { 0x0f, 0x84, 0, 0x80 } },
		{ 6, { 0x66, 0xe8, 0, 0x80, 0, 0 } },
		{ 6, { 0x66, 0xe9, 0, 0x80, 0, 0 } },
		{ 2, { 0xe2, 0xdf } },
		{ 4, { 0x66, 0x66, 0x85, 0xc0 } },
		{ 3, { 0xf0, 0x01, 0x00 } },
		{ 3, { 0x0f, 0x38, 0 } },
	};
	csh handles[2] = { 0 };
	bool ok = false;
	cs_opt_mnem ordinary = { X86_INS_UD2, "ud2" };
	if (cs_open(CS_ARCH_X86, CS_MODE_16, &handles[0]) ||
	    cs_open(CS_ARCH_X86, CS_MODE_16, &handles[1]) ||
	    cs_option(handles[1], CS_OPT_MNEMONIC, (size_t)&ordinary))
		goto done;
	for (unsigned att = 0; att < 2; ++att) {
		cs_opt_value syntax = att ? CS_OPT_SYNTAX_ATT :
					    CS_OPT_SYNTAX_INTEL;
		cs_err a = cs_option(handles[0], CS_OPT_SYNTAX, syntax);
		cs_err b = cs_option(handles[1], CS_OPT_SYNTAX, syntax);
		if (att && a == CS_ERR_X86_ATT && b == CS_ERR_X86_ATT)
			continue;
		if (a || b)
			goto done;
		for (unsigned phase = 0; phase < 4; ++phase) {
			for (unsigned side = 0; side < 2; ++side) {
				if (cs_option(handles[side], CS_OPT_DETAIL,
					      phase & 1 ? CS_OPT_OFF :
							  CS_OPT_ON) ||
				    cs_option(handles[side], CS_OPT_TEXT,
					      phase & 2 ? CS_OPT_OFF :
							  CS_OPT_ON))
					goto done;
			}
			for (unsigned op = 0x40; op < 0x60; ++op) {
				const uint8_t bytes[] = { 0x66, (uint8_t)op };
				for (unsigned off = 0; off <= 1; ++off) {
					if (!compare_at(handles, bytes + off,
							2 - off, 0xa5, 0x1000))
						goto done;
				}
			}
			for (unsigned i = 0; i < ARR_SIZE(cases); ++i) {
				for (size_t n = 0; n <= cases[i].size; ++n) {
					if (!compare_at(handles, cases[i].bytes,
							n, 0xa5,
							UINT64_MAX - 3))
						goto done;
				}
			}
		}
	}
	for (unsigned side = 0; side < 2; ++side) {
		if (cs_option(handles[side], CS_OPT_SYNTAX, CS_OPT_SYNTAX_INTEL) ||
		    cs_option(handles[side], CS_OPT_TEXT, CS_OPT_ON) ||
		    cs_option(handles[side], CS_OPT_DETAIL, CS_OPT_ON))
			goto done;
	}
	ok = check_callbacks(handles);
done:
	for (unsigned side = 0; side < 2; ++side)
		if (handles[side])
			cs_close(&handles[side]);
	return ok;
}

/* Exercise both common-header writers independently of host selection.
 * Compare the entire record, including padding and the untouched union. */
static bool check_word_header(void)
{
	cs_word_detail record = { 0 };
	cs_detail sparse, block;
	for (unsigned i = 0; i < 4; ++i) {
		record.regs_read[i] = (uint16_t)(0x100 + i);
		record.regs_write[i] = (uint16_t)(0x200 + i);
	}
	record.regs_read_count = record.regs_write_count = 4;
	for (unsigned i = 0; i < sizeof(record.groups); ++i)
		record.groups[i] = (uint8_t)(i + 1);
	for (unsigned i = 0; i <= sizeof(record.groups); ++i) {
		record.groups_count = (uint8_t)i;
		record.writeback = i & 1;
		memset(&sparse, 0xa5, sizeof(sparse));
		memset(&block, 0xa5, sizeof(block));
		word_put_common(&sparse, &record, false);
		word_put_common(&block, &record, true);
		if (memcmp(&sparse, &block, sizeof(block)) ||
		    block.writeback != record.writeback ||
		    block.groups_count != i)
			return false;
	}
	return true;
}

int main(void)
{
	if (!check_word_header()) {
		fprintf(stderr, "Different common detail headers\n");
		return 1;
	}
	private_iter = cs_disasm_iter;
	if (!check_projected_records(CS_MODE_32) ||
	    !check_projected_records(CS_MODE_64) || !check_legacy16())
		return 1;
	private_iter = X86_disasmIter32;
	if (!check_mode(CS_MODE_32))
		return 1;
	private_iter = X86_disasmIterText;
	if (!check_mode(CS_MODE_32) || !check_mode(CS_MODE_64) ||
	    !check_att_records(CS_MODE_32) || !check_att_records(CS_MODE_64))
		return 1;
	private_iter = X86_disasmIter;
	return check_mode(CS_MODE_32) && check_mode(CS_MODE_64) ? 0 : 1;
}
