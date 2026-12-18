/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include <capstone/capstone.h>
#include <stdio.h>
#include <string.h>

static bool check_implicit_copies(csh handle)
{
	for (unsigned reads = 0; reads <= MAX_IMPL_R_REGS; ++reads) {
		for (unsigned writes = 0; writes <= MAX_IMPL_W_REGS; ++writes) {
			for (unsigned overlap = 0; overlap < 3; ++overlap) {
				cs_detail detail = { 0 }, before;
				cs_insn insn = { 0 };
				insn.id = X86_INS_MOV;
				insn.detail = &detail;
				detail.regs_read_count = reads;
				detail.regs_write_count = writes;
				for (unsigned i = 0; i < reads; ++i)
					detail.regs_read[i] =
						(uint16_t)(i * 73 + 1);
				for (unsigned i = 0; i < writes; ++i)
					detail.regs_write[i] =
						(uint16_t)(65535 - i * 91);
				memcpy(&before, &detail, sizeof(detail));
				uint16_t actual[129], expected[129];
				memset(actual, 0xa5, sizeof(actual));
				memcpy(expected, actual, sizeof(actual));
				size_t write_offset =
					overlap == 0 ? 64 : overlap - 1;
				for (unsigned i = 0; i < reads; ++i)
					expected[i] = detail.regs_read[i];
				for (unsigned i = 0; i < writes; ++i)
					expected[write_offset + i] =
						detail.regs_write[i];
				uint8_t read_count = 0xa5, write_count = 0xa5;
				if (cs_regs_access(handle, &insn, actual,
						   &read_count,
						   actual + write_offset,
						   &write_count) != CS_ERR_OK ||
				    read_count != reads ||
				    write_count != writes ||
				    memcmp(actual, expected, sizeof(actual)) ||
				    memcmp(&detail, &before, sizeof(detail))) {
					fprintf(stderr,
						"implicit register copy: read=%u write=%u overlap=%u\n",
						reads, writes, overlap);
					return false;
				}
			}
		}
	}
	return true;
}

static bool check_test_operands(void)
{
	static const unsigned widths[] = { 1, 2, 4, 8 };
	static const unsigned modes[] = { 16, 32, 64 };
	static const x86_reg registers[] = { X86_REG_AL, X86_REG_AX,
					     X86_REG_EAX, X86_REG_RAX };
	static const uint32_t masks[] = { 0,	1,    9,	  10,
					  0x80, 0xff, 0x80000000, 0xffffffff };
	const uint64_t flags = X86_EFLAGS_RESET_OF | X86_EFLAGS_RESET_CF |
			       X86_EFLAGS_MODIFY_SF | X86_EFLAGS_MODIFY_ZF |
			       X86_EFLAGS_MODIFY_PF | X86_EFLAGS_UNDEFINED_AF;
	for (unsigned m = 0; m < sizeof(modes) / sizeof(modes[0]); ++m) {
		csh h = 0;
		cs_mode mode = modes[m] == 16 ? CS_MODE_16 :
			       modes[m] == 32 ? CS_MODE_32 :
						CS_MODE_64;
		if (cs_open(CS_ARCH_X86, mode, &h) != CS_ERR_OK)
			return false;
		if (cs_option(h, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) {
			cs_close(&h);
			return false;
		}
		cs_insn *insn = cs_malloc(h);
		if (!insn) {
			cs_close(&h);
			return false;
		}
		bool ok = true;
		for (unsigned syntax = 0; syntax < 2 && ok; ++syntax) {
			cs_err err = cs_option(h, CS_OPT_SYNTAX,
					       syntax ? CS_OPT_SYNTAX_ATT :
							CS_OPT_SYNTAX_INTEL);
			if (syntax && err == CS_ERR_X86_ATT)
				continue;
			if (err != CS_ERR_OK) {
				ok = false;
				break;
			}
			for (unsigned text = 0; text < 2 && ok; ++text) {
				if (cs_option(h, CS_OPT_TEXT,
					      text ? CS_OPT_ON : CS_OPT_OFF)) {
					ok = false;
					break;
				}
				for (unsigned w = 0; w < 4 && ok; ++w) {
					unsigned width = widths[w];
					if (width == 8 && modes[m] != 64)
						continue;
					for (unsigned form = 0; form < 2 && ok;
					     ++form) {
						for (unsigned v = 0;
						     v <
						     sizeof(masks) /
							     sizeof(masks[0]);
						     ++v) {
							uint8_t bytes[8],
								*end = bytes;
							if ((width == 2 &&
							     modes[m] != 16) ||
							    (width == 4 &&
							     modes[m] == 16))
								*end++ = 0x66;
							if (width == 8)
								*end++ = 0x48;
							*end++ =
								(uint8_t)((form ? 0xf6 :
										  0xa8) +
									  (width !=
									   1));
							if (form)
								*end++ = 0xc0;
							unsigned immediate_size =
								width > 4 ?
									4 :
									width;
							for (unsigned b = 0;
							     b < immediate_size;
							     ++b)
								*end++ =
									(uint8_t)(masks[v] >>
										  (b *
										   8));
							const uint8_t *cursor =
								bytes;
							size_t left =
								(size_t)(end -
									 bytes);
							uint64_t pc = 0x1000;
							cs_regs reads, writes;
							uint8_t nr = 0, nw = 0;
							bool decoded =
								cs_disasm_iter(
									h,
									&cursor,
									&left,
									&pc,
									insn) &&
								left == 0 &&
								insn->id ==
									X86_INS_TEST;
							if (!text) {
								ok = decoded &&
								     !insn->mnemonic
									      [0] &&
								     !insn->op_str
									      [0];
								if (!ok)
									fprintf(stderr,
										"TEST textless decode failed\n");
								if (!ok)
									break;
								continue;
							}
							ok = decoded &&
							     insn->detail->x86
									     .op_count ==
								     2 &&
							     insn->detail->x86
									     .eflags ==
								     flags &&
							     cs_regs_access(
								     h, insn,
								     reads, &nr,
								     writes,
								     &nw) ==
								     CS_ERR_OK &&
							     nr == 1 &&
							     reads[0] ==
								     registers[w] &&
							     nw == 1 &&
							     writes[0] ==
								     X86_REG_EFLAGS;
							if (ok) {
								const cs_x86 *x =
									&insn->detail
										 ->x86;
								unsigned reg_slot =
									x->operands[0].type ==
											X86_OP_REG ?
										0 :
										1;
								ok = x->operands[reg_slot]
										     .type ==
									     X86_OP_REG &&
								     x->operands[reg_slot]
										     .reg ==
									     registers[w] &&
								     x->operands[reg_slot]
										     .size ==
									     width &&
								     x->operands[reg_slot]
										     .access ==
									     CS_AC_READ &&
								     x->operands[1 -
										 reg_slot]
										     .type ==
									     X86_OP_IMM &&
								     x->operands[1 -
										 reg_slot]
										     .access ==
									     0;
							}
							if (!ok) {
								fprintf(stderr,
									"TEST operand access: mode=%u width=%u form=%u syntax=%u text=%u value=%08x reads=%u writes=%u\n",
									modes[m],
									width,
									form,
									syntax,
									text,
									masks[v],
									nr, nw);
								break;
							}
						}
					}
				}
			}
		}
		cs_free(insn, 1);
		cs_close(&h);
		if (!ok)
			return false;
	}
	return true;
}

static bool check_scalar_move_flags(void)
{
	const cs_mode modes[] = { CS_MODE_16, CS_MODE_32, CS_MODE_64 };
	for (unsigned mode = 0; mode < sizeof(modes) / sizeof(modes[0]);
	     ++mode) {
		csh h;
		if (cs_open(CS_ARCH_X86, modes[mode], &h) ||
		    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON))
			return false;
		cs_insn *insn = cs_malloc(h);
		if (!insn) {
			cs_close(&h);
			return false;
		}
		bool ok = true;
		for (unsigned att = 0; att < 2 && ok; ++att) {
			cs_err err = cs_option(h, CS_OPT_SYNTAX,
					       att ? CS_OPT_SYNTAX_ATT :
						     CS_OPT_SYNTAX_INTEL);
			if (att && err == CS_ERR_X86_ATT)
				continue;
			if (err != CS_ERR_OK) {
				ok = false;
				break;
			}
			/* The shared MOVSD public ID also names a direction-dependent string move. */
			static const uint8_t strings[][3] = {
				{ 0xa4 },	{ 0xa5 },	{ 0x66, 0xa5 },
				{ 0x67, 0xa5 }, { 0xf3, 0xa5 }, { 0xf2, 0xa5 }
			};
			for (unsigned n = 0;
			     n < sizeof(strings) / sizeof(strings[0]); ++n) {
				const uint8_t *p = strings[n];
				size_t left = sizeof(strings[n]);
				uint64_t pc = 0;
				if (!cs_disasm_iter(h, &p, &left, &pc, insn) ||
				    insn->detail->x86.eflags !=
					    X86_EFLAGS_TEST_DF) {
					fprintf(stderr,
						"string move DF: mode=%u syntax=%u case=%u\n",
						modes[mode], att, n);
					ok = false;
					break;
				}
			}
			if (cs_support(CS_SUPPORT_X86_REDUCE))
				continue;
			for (unsigned prefix = 0xf2; prefix <= 0xf3 && ok;
			     ++prefix)
				for (unsigned opcode = 0x10;
				     opcode <= 0x11 && ok; ++opcode)
					for (unsigned rex = 0;
					     rex <= (mode == 2 ? 16u : 0u) &&
					     ok;
					     ++rex)
						for (unsigned modrm = 0;
						     modrm < 256 && ok;
						     ++modrm) {
							uint8_t bytes[15] = { 0 },
								*end = bytes;
							*end++ =
								(uint8_t)prefix;
							if (rex)
								*end++ =
									(uint8_t)(0x3f +
										  rex);
							*end++ = 0x0f;
							*end++ =
								(uint8_t)opcode;
							*end++ = (uint8_t)modrm;
							*end++ = 0x24;
							*end++ = 0x80;
							*end++ = 0xff;
							const uint8_t *p =
								bytes;
							size_t left =
								sizeof(bytes);
							uint64_t pc = 0;
							if (!cs_disasm_iter(
								    h, &p,
								    &left, &pc,
								    insn) ||
							    insn->id !=
								    (prefix == 0xf2 ?
									     X86_INS_MOVSD :
									     X86_INS_MOVSS) ||
							    insn->detail->x86.eflags !=
								    0) {
								fprintf(stderr,
									"scalar move flags: mode=%u syntax=%u prefix=%x opcode=%x rex=%u modrm=%x\n",
									modes[mode],
									att,
									prefix,
									opcode,
									rex,
									modrm);
								ok = false;
								break;
							}
							cs_regs reads, writes;
							uint8_t nr, nw;
							if (cs_regs_access(
								    h, insn,
								    reads, &nr,
								    writes,
								    &nw) !=
							    CS_ERR_OK) {
								ok = false;
								break;
							}
							for (unsigned n = 0;
							     n < nr; ++n)
								if (reads[n] ==
								    X86_REG_EFLAGS)
									ok = false;
							for (unsigned n = 0;
							     n < nw; ++n)
								if (writes[n] ==
								    X86_REG_EFLAGS)
									ok = false;
						}
			/* Vector forms already have separate metadata and must retain zero flags. */
			static const uint8_t vectors[][6] = {
				{ 0xc5, 0xea, 0x10, 0xc1 },
				{ 0xc5, 0xeb, 0x11, 0xc1 },
				{ 0x62, 0xf1, 0x6e, 0x08, 0x10, 0xc1 },
				{ 0x62, 0xf1, 0xef, 0x08, 0x11, 0xc1 }
			};
			if (mode != 0)
				for (unsigned n = 0;
				     n < sizeof(vectors) / sizeof(vectors[0]) &&
				     ok;
				     ++n) {
					const uint8_t *p = vectors[n];
					size_t left = sizeof(vectors[n]);
					uint64_t pc = 0;
					if (!cs_disasm_iter(h, &p, &left, &pc,
							    insn) ||
					    insn->id !=
						    (n % 2 ? X86_INS_VMOVSD :
							     X86_INS_VMOVSS) ||
					    insn->detail->x86.eflags != 0)
						ok = false;
				}
		}
		cs_free(insn, 1);
		cs_close(&h);
		if (!ok)
			return false;
	}
	return true;
}

static bool check_vector_compare_flags(void)
{
	const cs_mode modes[] = { CS_MODE_16, CS_MODE_32, CS_MODE_64 };
	for (unsigned mode = 0; mode < sizeof(modes) / sizeof(modes[0]);
	     ++mode) {
		csh h;
		if (cs_open(CS_ARCH_X86, modes[mode], &h))
			return false;
		if (cs_option(h, CS_OPT_DETAIL, CS_OPT_ON)) {
			cs_close(&h);
			return false;
		}
		cs_insn *insn = cs_malloc(h);
		if (!insn) {
			cs_close(&h);
			return false;
		}
		bool ok = true;
		for (unsigned att = 0; att < 2 && ok; ++att) {
			cs_err err = cs_option(h, CS_OPT_SYNTAX,
					       att ? CS_OPT_SYNTAX_ATT :
						     CS_OPT_SYNTAX_INTEL);
			if (att && err == CS_ERR_X86_ATT)
				continue;
			if (err) {
				ok = false;
				break;
			}
			const uint8_t integer_controls[][4] = {
				{ 0x39, 0xc8 }, { 0xa7 }, { 0x66, 0xa7 }
			};
			for (unsigned n = 0;
			     n < sizeof(integer_controls) /
					 sizeof(integer_controls[0]);
			     ++n) {
				const uint8_t *p = integer_controls[n];
				size_t left = sizeof(integer_controls[n]);
				uint64_t pc = 0;
				if (!cs_disasm_iter(h, &p, &left, &pc, insn) ||
				    !(insn->detail->x86.eflags &
				      X86_EFLAGS_MODIFY_ZF) ||
				    (n && !(insn->detail->x86.eflags &
					    X86_EFLAGS_TEST_DF))) {
					ok = false;
					break;
				}
			}
			if (cs_support(CS_SUPPORT_X86_REDUCE))
				continue;
			const uint8_t floating_controls[][4] = {
				{ 0x0f, 0x2e, 0xc1 },
				{ 0x0f, 0x2f, 0xc1 },
				{ 0x66, 0x0f, 0x2e, 0xc1 },
				{ 0x66, 0x0f, 0x2f, 0xc1 }
			};
			for (unsigned n = 0;
			     n < sizeof(floating_controls) /
					 sizeof(floating_controls[0]);
			     ++n) {
				const uint8_t *p = floating_controls[n];
				size_t left = sizeof(floating_controls[n]);
				uint64_t pc = 0;
				if (!cs_disasm_iter(h, &p, &left, &pc, insn) ||
				    !(insn->detail->x86.eflags &
				      X86_EFLAGS_MODIFY_ZF)) {
					ok = false;
					break;
				}
			}
			const uint8_t prefixes[] = { 0, 0x66, 0xf2, 0xf3 };
			for (unsigned prefix = 0;
			     prefix < sizeof(prefixes) && ok; ++prefix)
				for (unsigned rex = 0;
				     rex <= (modes[mode] == CS_MODE_64 ? 16u :
									 0u) &&
				     ok;
				     ++rex)
					for (unsigned imm = 0; imm < 256 && ok;
					     ++imm)
						for (unsigned mr = 0;
						     mr < 256 && ok; ++mr) {
							/* Every predicate byte, plus all addressing forms at alias boundaries. */
							if (imm > 8 &&
							    imm != 255 &&
							    mr != 0xc1 &&
							    mr != 1)
								continue;
							uint8_t bytes[15] = { 0 },
								*end = bytes;
							if (prefixes[prefix])
								*end++ = prefixes
									[prefix];
							if (rex)
								*end++ =
									(uint8_t)(0x3f +
										  rex);
							*end++ = 0x0f;
							*end++ = 0xc2;
							*end++ = (uint8_t)mr;
							if (mr < 0xc0) {
								const unsigned
									mod = mr >>
									      6,
									rm = mr &
									     7;
								if (modes[mode] !=
									    CS_MODE_16 &&
								    rm == 4)
									*end++ =
										0x24;
								unsigned displacement =
									mod == 1 ?
										1 :
									mod == 2 ?
										(modes[mode] == CS_MODE_16 ?
											 2 :
											 4) :
										(rm == (modes[mode] == CS_MODE_16 ?
												6u :
												5u) ?
											 (modes[mode] == CS_MODE_16 ?
												  2u :
												  4u) :
											 0u);
								while (displacement--)
									*end++ =
										0x12;
							}
							*end++ = (uint8_t)imm;
							const uint8_t *p =
								bytes;
							size_t left =
								(size_t)(end -
									 bytes);
							uint64_t pc = 0;
							if (!cs_disasm_iter(
								    h, &p,
								    &left, &pc,
								    insn) ||
							    left ||
							    insn->detail->x86
								    .eflags) {
								fprintf(stderr,
									"vector compare flags: mode=%u syntax=%u prefix=%x rex=%u modrm=%x imm=%x flags=%llx\n",
									modes[mode],
									att,
									prefixes[prefix],
									rex, mr,
									imm,
									(unsigned long long)insn
										->detail
										->x86
										.eflags);
								ok = false;
								break;
							}
							cs_regs reads, writes;
							uint8_t nr, nw;
							if (cs_regs_access(
								    h, insn,
								    reads, &nr,
								    writes,
								    &nw)) {
								ok = false;
								break;
							}
							for (unsigned i = 0;
							     i < nr; ++i)
								if (reads[i] ==
								    X86_REG_EFLAGS)
									ok = false;
							for (unsigned i = 0;
							     i < nw; ++i)
								if (writes[i] ==
								    X86_REG_EFLAGS)
									ok = false;
						}
			if (modes[mode] != CS_MODE_16) {
				const uint8_t vectors[][8] = {
					{ 0xc5, 0xf8, 0xc2, 0xc1, 0 },
					{ 0xc5, 0xf9, 0xc2, 0xc1, 0 },
					{ 0xc5, 0xfa, 0xc2, 0xc1, 0 },
					{ 0xc5, 0xfb, 0xc2, 0xc1, 0 },
					{ 0x62, 0xf1, 0x7c, 0x08, 0xc2, 0xc1,
					  0 },
					{ 0x62, 0xf1, 0xfd, 0x08, 0xc2, 0xc1,
					  0 },
					{ 0x62, 0xf1, 0x7e, 0x08, 0xc2, 0xc1,
					  0 },
					{ 0x62, 0xf1, 0xff, 0x08, 0xc2, 0xc1,
					  0 }
				};
				for (unsigned n = 0;
				     n < sizeof(vectors) / sizeof(vectors[0]) &&
				     ok;
				     ++n) {
					const uint8_t *p = vectors[n];
					size_t left = sizeof(vectors[n]);
					uint64_t pc = 0;
					if (!cs_disasm_iter(h, &p, &left, &pc,
							    insn) ||
					    insn->detail->x86.eflags)
						ok = false;
				}
			}
		}
		cs_free(insn, 1);
		cs_close(&h);
		if (!ok)
			return false;
	}
	return true;
}

static bool check_mov_access(csh handle, cs_mode mode, bool att)
{
	const uint16_t base = mode == CS_MODE_32 ? X86_REG_EAX : X86_REG_RAX;
	const uint16_t index = mode == CS_MODE_32 ? X86_REG_ECX : X86_REG_RCX;
	const struct {
		uint8_t code[7], size, nread;
		uint16_t reads[3];
	} cases[] = {
		{ { 0x8b, 0x10 }, 2, 1, { base } },
		{ { 0x8b, 0x14, 0x00 }, 3, 1, { base } },
		{ { 0x8b, 0x14, 0x08 }, 3, 2, { base, index } },
		{ { 0x64, 0x8b, 0x10 }, 3, 2, { X86_REG_FS, base } },
		{ { 0x8b, 0x14, 0x25, 4, 0, 0, 0 }, 7, 0, { 0 } },
		/* Both operands of a store contribute to the read list. */
		{ { 0x89, 0x10 },
		  2,
		  2,
		  { att ? X86_REG_EDX : base, att ? base : X86_REG_EDX } },
		{ { 0x89, 0x14, 0x08 },
		  3,
		  3,
		  { att ? X86_REG_EDX : base, att ? base : index,
		    att ? index : X86_REG_EDX } },
	};
	for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
		const bool store = cases[i].code[0] == 0x89;
		// Intel lists the destination first, AT&T the source.
		const unsigned mem_op = store ? att : !att;
		cs_insn *insn = NULL;
		if (cs_disasm(handle, cases[i].code, cases[i].size, 0, 1,
			      &insn) != 1)
			return false;
		cs_regs reads, writes;
		uint8_t nr, nw;
		const cs_x86 *x86 = &insn->detail->x86;
		const bool ok =
			insn->id == X86_INS_MOV &&
			insn->size == cases[i].size && x86->op_count == 2 &&
			x86->operands[mem_op].type == X86_OP_MEM &&
			cs_regs_access(handle, insn, reads, &nr, writes, &nw) ==
				CS_ERR_OK &&
			nr == cases[i].nread &&
			(store ? nw == 0 :
				 nw == 1 && writes[0] == X86_REG_EDX) &&
			!memcmp(reads, cases[i].reads, nr * sizeof(reads[0]));
		cs_free(insn, 1);
		if (!ok) {
			fprintf(stderr, "MOV access: mode=%u AT&T=%u case=%u\n",
				mode, att, i);
			return false;
		}
	}
	return true;
}

static bool check_scalar_segment_reads(void)
{
	const cs_mode modes[] = { CS_MODE_16, CS_MODE_32, CS_MODE_64 };
	for (unsigned mode = 0; mode < sizeof(modes) / sizeof(modes[0]);
	     ++mode) {
		csh h;
		if (cs_open(CS_ARCH_X86, modes[mode], &h))
			return false;
		if (cs_option(h, CS_OPT_DETAIL, CS_OPT_ON)) {
			cs_close(&h);
			return false;
		}
		cs_insn *insn = cs_malloc(h);
		if (!insn) {
			cs_close(&h);
			return false;
		}
		bool ok = true;
		for (unsigned att = 0; att < 2 && ok; ++att) {
			cs_err err = cs_option(h, CS_OPT_SYNTAX,
					       att ? CS_OPT_SYNTAX_ATT :
						     CS_OPT_SYNTAX_INTEL);
			if (att && err == CS_ERR_X86_ATT)
				continue;
			if (err) {
				ok = false;
				break;
			}
			if (modes[mode] != CS_MODE_16 &&
			    !check_mov_access(h, modes[mode], att)) {
				ok = false;
				break;
			}
			const uint8_t strings[][3] = {
				{ 0xa4 },	{ 0xa5 },	{ 0xa6 },
				{ 0xa7 },	{ 0x66, 0xa5 }, { 0x66, 0xa7 },
				{ 0x67, 0xa5 }, { 0x67, 0xa7 }, { 0xf3, 0xa5 },
				{ 0xf2, 0xa7 }
			};
			for (unsigned n = 0;
			     n < sizeof(strings) / sizeof(strings[0]); ++n) {
				const uint8_t *p = strings[n];
				size_t left = sizeof(strings[n]);
				uint64_t pc = 0;
				if (!cs_disasm_iter(h, &p, &left, &pc, insn)) {
					ok = false;
					break;
				}
				bool ds = false;
				for (unsigned i = 0;
				     i < insn->detail->regs_read_count; ++i)
					ds |= insn->detail->regs_read[i] ==
					      X86_REG_DS;
				if (n < 6) {
					x86_reg source =
						modes[mode] == CS_MODE_16 ?
							X86_REG_SI :
						modes[mode] == CS_MODE_32 ?
							X86_REG_ESI :
							X86_REG_RSI;
					x86_reg destination =
						modes[mode] == CS_MODE_16 ?
							X86_REG_DI :
						modes[mode] == CS_MODE_32 ?
							X86_REG_EDI :
							X86_REG_RDI;
					bool has_source = false,
					     has_destination = false;
					for (unsigned i = 0;
					     i < insn->detail->regs_read_count;
					     ++i) {
						has_source |=
							insn->detail
								->regs_read[i] ==
							source;
						has_destination |=
							insn->detail
								->regs_read[i] ==
							destination;
					}
					if (!has_source || !has_destination) {
						fprintf(stderr,
							"string indices: mode=%u syntax=%u case=%u\n",
							modes[mode], att, n);
						ok = false;
						break;
					}
				}
				if (ds != (modes[mode] != CS_MODE_64)) {
					fprintf(stderr,
						"string DS: mode=%u syntax=%u case=%u\n",
						modes[mode], att, n);
					ok = false;
					break;
				}
			}
			if (cs_support(CS_SUPPORT_X86_REDUCE))
				continue;
			const uint8_t opcodes[] = { 0x10, 0x11, 0xc2 };
			for (unsigned o = 0; o < sizeof(opcodes) && ok; ++o)
				for (unsigned rex = 0;
				     rex <= (modes[mode] == CS_MODE_64 ? 16u :
									 0u) &&
				     ok;
				     ++rex)
					for (unsigned mr = 0; mr < 256 && ok;
					     ++mr) {
						uint8_t bytes[15] = { 0 },
							*end = bytes;
						*end++ = 0xf2;
						if (rex)
							*end++ =
								(uint8_t)(0x3f +
									  rex);
						*end++ = 0x0f;
						*end++ = opcodes[o];
						*end++ = (uint8_t)mr;
						*end++ = 0x24;
						*end++ = 0x80;
						*end++ = 0xff;
						const uint8_t *p = bytes;
						size_t left = sizeof(bytes);
						uint64_t pc = 0;
						if (!cs_disasm_iter(h, &p,
								    &left, &pc,
								    insn)) {
							ok = false;
							break;
						}
						if (insn->detail
							    ->regs_read_count) {
							fprintf(stderr,
								"scalar DS: mode=%u syntax=%u opcode=%x rex=%u modrm=%x implicit=%u first=%u\n",
								modes[mode],
								att, opcodes[o],
								rex, mr,
								insn->detail
									->regs_read_count,
								insn->detail->regs_read
									[0]);
							ok = false;
							break;
						}
						if (mr >= 0xc0) {
							cs_regs reads, writes;
							uint8_t nr, nw;
							if (cs_regs_access(
								    h, insn,
								    reads, &nr,
								    writes,
								    &nw)) {
								ok = false;
								break;
							}
							for (unsigned i = 0;
							     i < nr; ++i)
								if (reads[i] ==
								    X86_REG_DS)
									ok = false;
						}
					}
		}
		cs_free(insn, 1);
		cs_close(&h);
		if (!ok)
			return false;
	}
	return true;
}

static bool check_near_indirect_access(csh handle)
{
	const cs_mode modes[] = { CS_MODE_16, CS_MODE_32, CS_MODE_64 };
	for (unsigned mode = 0; mode < 3; ++mode) {
		if (cs_option(handle, CS_OPT_MODE, modes[mode]) != CS_ERR_OK)
			return false;
		for (unsigned jump = 0; jump < 2; ++jump) {
			for (unsigned reg = 0; reg < 2; ++reg) {
				const uint8_t code[] = {
					0xff, (uint8_t)((jump ? 0x20 : 0x10) |
							(reg ? 0xc0 : 0))
				};
				cs_insn *insn = NULL;
				if (cs_disasm(handle, code, sizeof(code), 0, 1,
					      &insn) != 1)
					return false;
				const cs_x86 *x = &insn->detail->x86;
				bool ok = insn->id ==
						  (jump ? X86_INS_JMP : X86_INS_CALL) &&
					  x->op_count == 1 &&
					  x->operands[0].type ==
						  (reg ? X86_OP_REG : X86_OP_MEM) &&
					  x->operands[0].access == CS_AC_READ;
				cs_free(insn, 1);
				if (!ok) {
					fprintf(stderr,
						"Indirect target access: mode=%u ModR/M=%02x\n",
						(unsigned)modes[mode], code[1]);
					return false;
				}
			}
		}
	}
	return true;
}


static bool check_vzero_access(csh handle)
{
	if (cs_support(CS_SUPPORT_X86_REDUCE))
		return true;

	const cs_mode modes[] = { CS_MODE_32, CS_MODE_16, CS_MODE_64 };
	const size_t syntaxes[] = { CS_OPT_SYNTAX_INTEL, CS_OPT_SYNTAX_ATT };
	const struct {
		uint8_t code[4];
		uint8_t size;
		unsigned int id;
	} cases[] = {
		{ { 0xc5, 0xf8, 0x77 }, 3, X86_INS_VZEROUPPER },
		{ { 0xc5, 0xfc, 0x77 }, 3, X86_INS_VZEROALL },
		{ { 0xc4, 0xe1, 0x78, 0x77 }, 4, X86_INS_VZEROUPPER },
		{ { 0xc4, 0xe1, 0x7c, 0x77 }, 4, X86_INS_VZEROALL },
	};
	for (unsigned syntax = 0; syntax < 2; ++syntax) {
		cs_err err = cs_option(handle, CS_OPT_SYNTAX, syntaxes[syntax]);
		if (err == CS_ERR_X86_ATT)
			continue;
		if (err != CS_ERR_OK)
			return false;
		for (unsigned m = 0; m < 3; ++m) {
			if (cs_option(handle, CS_OPT_MODE, modes[m]) != CS_ERR_OK)
				return false;
			const unsigned expected = modes[m] == CS_MODE_64 ? 16 : 8;
			for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
				cs_insn *insn;
				if (cs_disasm(handle, cases[i].code, cases[i].size,
					      0, 1, &insn) != 1)
					return false;
				cs_regs reads, writes;
				uint8_t nr = 0, nw = 0;
				bool ok = insn->id == cases[i].id &&
					  insn->detail->x86.op_count == 0 &&
					  insn->detail->regs_write_count == expected &&
					  cs_regs_access(handle, insn, reads, &nr,
							 writes, &nw) == CS_ERR_OK &&
					  nw == expected;
				for (unsigned j = 0; ok && j < expected; ++j)
					ok = writes[j] == X86_REG_YMM0 + j &&
					     writes[j] == insn->detail->regs_write[j];
				cs_free(insn, 1);
				if (!ok) {
					fprintf(stderr, "VZERO access: mode=%u syntax=%zu size=%u id=%u expected=%u\n",
						(unsigned)modes[m], syntaxes[syntax],
						cases[i].size, cases[i].id, expected);
					return false;
				}
			}
		}
	}
	return true;
}

static bool check_timestamp_writes(csh handle)
{
	const cs_mode modes[] = { CS_MODE_16, CS_MODE_32, CS_MODE_64 };
	const uint8_t code[][3] = { { 0x0f, 0x31 }, { 0x0f, 0x01, 0xf9 } };
	for (unsigned m = 0; m < 3; ++m) {
		if (cs_option(handle, CS_OPT_MODE, modes[m]) != CS_ERR_OK)
			return false;
		const bool wide = modes[m] == CS_MODE_64;
		for (unsigned aux = 0; aux < 2; ++aux) {
			cs_insn *insn;
			const unsigned count = 2 + aux;
			if (cs_disasm(handle, code[aux], count, 0, 1, &insn) != 1)
				return false;
			const uint16_t expected[] = {
				wide ? X86_REG_RAX : X86_REG_EAX,
				aux ? (wide ? X86_REG_RCX : X86_REG_ECX)
				    : (wide ? X86_REG_RDX : X86_REG_EDX),
				wide ? X86_REG_RDX : X86_REG_EDX,
			};
			cs_regs reads, writes;
			uint8_t nr = 0, nw = 0;
			const size_t bytes = count * sizeof(expected[0]);
			const bool ok = insn->detail->regs_write_count == count &&
					!memcmp(insn->detail->regs_write, expected, bytes) &&
					cs_regs_access(handle, insn, reads, &nr, writes, &nw) == CS_ERR_OK &&
					nw == count && !memcmp(writes, expected, bytes);
			cs_free(insn, 1);
			if (!ok) {
				fprintf(stderr, "Timestamp register order: mode=%u aux=%u\n",
					(unsigned)modes[m], aux);
				return false;
			}
		}
	}
	return true;
}

#ifndef CAPSTONE_X86_REDUCE
enum evex_compare_source {
	COMPARE_REGISTER,
	COMPARE_MEMORY,
	COMPARE_BROADCAST,
	COMPARE_SAE,
};

static bool check_evex_float_compare_case(csh handle, cs_insn *insn,
					  cs_mode mode, uint8_t format,
					  unsigned ll,
					  enum evex_compare_source form,
					  bool masked, uint8_t predicate)
{
	static const x86_reg src[] = { X86_REG_XMM2, X86_REG_YMM2,
				       X86_REG_ZMM2 };
	static const x86_reg rm[] = { X86_REG_XMM3, X86_REG_YMM3,
				      X86_REG_ZMM3 };
	const x86_reg base = mode == CS_MODE_64 ? X86_REG_RAX : X86_REG_EAX;
	const bool memory = form == COMPARE_MEMORY || form == COMPARE_BROADCAST;
	const bool embedded = form == COMPARE_BROADCAST || form == COMPARE_SAE;
	const uint8_t flags = 0x08 | (ll << 5) | (embedded << 4) | masked;
	const uint8_t bytes[] = {
		0x62,	   0xf1, 0x68 | format,
		flags,	   0xc2, memory ? 0x30 : 0xf3,
		predicate,
	};
	const uint8_t *code = bytes;
	size_t left = sizeof(bytes);
	uint64_t address = 0x1000;
	if (!cs_disasm_iter(handle, &code, &left, &address, insn) || left)
		return false;

	const cs_x86 *x = &insn->detail->x86;
	bool dst = false, mask = false, first = false, second = false;
	for (unsigned i = 0; i < x->op_count; ++i) {
		const cs_x86_op *op = &x->operands[i];
		if (op->type == X86_OP_REG && op->reg == X86_REG_K6)
			dst = op->access == CS_AC_WRITE;
		if (op->type == X86_OP_REG && op->reg == X86_REG_K1)
			mask = op->access == CS_AC_READ;
		if (op->type == X86_OP_REG && op->reg == src[ll])
			first = op->access == CS_AC_READ;
		if ((!memory && op->type == X86_OP_REG && op->reg == rm[ll]) ||
		    (memory && op->type == X86_OP_MEM && op->mem.base == base))
			second = op->access == CS_AC_READ;
		if (op->type == X86_OP_IMM && op->access)
			return false;
	}
	cs_regs reads, writes;
	uint8_t nr, nw;
	return dst && mask == masked && first && second && !x->eflags &&
	       cs_regs_access(handle, insn, reads, &nr, writes, &nw) ==
		       CS_ERR_OK &&
	       nr == 2 + masked && nw == 1 && writes[0] == X86_REG_K6;
}

static bool check_evex_float_compare(csh handle, cs_mode mode, bool att)
{
	static const uint8_t formats[] = {
		0x04, /* packed single */
		0x85, /* packed double */
		0x06, /* scalar single */
		0x87, /* scalar double */
	};
	cs_insn *insn = cs_malloc(handle);
	if (!insn)
		return false;
	bool success = true;
	for (unsigned f = 0; f < sizeof(formats); ++f) {
		const bool scalar = f >= 2;
		for (unsigned ll = 0; ll < (scalar ? 1u : 3u); ++ll) {
			for (unsigned form = 0; form <= COMPARE_SAE; ++form) {
				if ((scalar && form == COMPARE_BROADCAST) ||
				    (!scalar && form == COMPARE_SAE && ll != 2))
					continue;
				for (unsigned mask = 0; mask < 2; ++mask) {
					for (unsigned imm = 1; imm <= 33;
					     imm += 32) {
						if (check_evex_float_compare_case(
							    handle, insn, mode,
							    formats[f], ll,
							    form, mask, imm))
							continue;
						fprintf(stderr,
							"EVEX float compare access: mode=%u AT&T=%u format=%02x LL=%u form=%u mask=%u immediate=%u\n",
							mode, att, formats[f],
							ll, form, mask, imm);
						success = false;
						goto done;
					}
				}
			}
		}
	}
done:
	cs_free(insn, 1);
	return success;
}
#endif
#ifndef CAPSTONE_X86_REDUCE
static bool check_evex_test_mask(csh handle, cs_mode mode, bool att)
{
	static const x86_reg src[] = { X86_REG_XMM3, X86_REG_YMM3, X86_REG_ZMM3 };
	static const x86_reg rm[] = { X86_REG_XMM4, X86_REG_YMM4, X86_REG_ZMM4 };
	const x86_reg base = mode == CS_MODE_64 ? X86_REG_RBX : X86_REG_EBX;
	cs_insn *insn = cs_malloc(handle);
	if (!insn)
		return false;
	bool result = false;
	for (unsigned opcode = 0x26; opcode <= 0x27; ++opcode) {
		for (unsigned w = 0; w < 2; ++w) {
			for (unsigned negative = 0; negative < 2; ++negative) {
				for (unsigned ll = 0; ll < 3; ++ll) {
					for (unsigned form = 0; form < 6; ++form) {
						const bool memory = form >= 2;
						const bool broadcast = form >= 4;
						const bool masked = form & 1;
						if (broadcast && opcode == 0x26)
							continue;
						const uint8_t bytes[] = {
							0x62, 0xf2, (negative ? 0x66 : 0x65) | (w << 7),
							0x08 | (ll << 5) | (broadcast << 4) | masked,
							opcode, memory ? 0x13 : 0xd4,
						};
						const uint8_t *code = bytes;
						size_t left = sizeof(bytes);
						uint64_t address = 0x1000;
						if (!cs_disasm_iter(handle, &code, &left, &address, insn) || left)
							goto failure;
						const cs_x86 *x = &insn->detail->x86;
						const cs_x86_op *dst = &x->operands[att ? 2 : 0];
						const cs_x86_op *mask = &x->operands[att ? 3 : 1];
						const cs_x86_op *first = &x->operands[1 + (!att && masked)];
						const cs_x86_op *second = &x->operands[att ? 0 : 2 + masked];
						cs_regs reads, writes;
						uint8_t nr, nw;
						if (x->op_count == 3 + masked && !x->eflags &&
						    dst->type == X86_OP_REG && dst->reg == X86_REG_K2 &&
						    dst->access == CS_AC_WRITE &&
						    (!masked || (mask->type == X86_OP_REG &&
								 mask->reg == X86_REG_K1 && mask->access == CS_AC_READ)) &&
						    first->type == X86_OP_REG && first->reg == src[ll] &&
						    first->access == CS_AC_READ && second->access == CS_AC_READ &&
						    (memory ? second->type == X86_OP_MEM && second->mem.base == base
							    : second->type == X86_OP_REG && second->reg == rm[ll]) &&
						    cs_regs_access(handle, insn, reads, &nr, writes, &nw) == CS_ERR_OK &&
						    nr == 2 + masked && nw == 1 && writes[0] == X86_REG_K2 &&
						    reads[0] == (att ? (memory ? base : rm[ll]) : (masked ? X86_REG_K1 : src[ll])) &&
						    reads[1] == (att || masked ? src[ll] : (memory ? base : rm[ll])) &&
						    (!masked || reads[2] == (att ? X86_REG_K1 : (memory ? base : rm[ll]))))
							continue;
					failure:
						fprintf(stderr, "EVEX mask test access mode=%u AT&T=%u bytes=62f2%02x%02x%02x%02x\n",
							mode, att, bytes[2], bytes[3], bytes[4], bytes[5]);
						goto done;
					}
				}
			}
		}
	}
	result = true;
done:
	cs_free(insn, 1);
	return result;
}
#endif


#ifndef CAPSTONE_X86_REDUCE
static bool check_evex_logical_access(csh handle, cs_mode mode, bool att)
{
	const unsigned opcodes[] = { 0xdb, 0xdf, 0xeb, 0xef };
	const unsigned ids[][2] = {
		{ X86_INS_VPANDD, X86_INS_VPANDQ },
		{ X86_INS_VPANDND, X86_INS_VPANDNQ },
		{ X86_INS_VPORD, X86_INS_VPORQ },
		{ X86_INS_VPXORD, X86_INS_VPXORQ },
	};
	const x86_reg vectors[] = { X86_REG_XMM0, X86_REG_YMM0, X86_REG_ZMM0 };
	const x86_reg base = mode == CS_MODE_64 ? X86_REG_RBX : X86_REG_EBX;
	cs_insn *insn = cs_malloc(handle);
	if (!insn)
		return false;
	bool result = false;
	for (unsigned op = 0; op < sizeof(opcodes) / sizeof(opcodes[0]); ++op) {
		for (unsigned w = 0; w < 2; ++w) {
			for (unsigned ll = 0; ll < 3; ++ll) {
				const x86_reg dst_reg = vectors[ll] + 2;
				const x86_reg src_reg = vectors[ll] + 3;
				const x86_reg rm_reg = vectors[ll] + 4;
				for (unsigned form = 0; form < 3; ++form) {
					const bool memory = form != 0;
					const bool broadcast = form == 2;
					for (unsigned decorator = 0; decorator < 3; ++decorator) {
						const bool masked = decorator != 0;
						const bool merge = decorator == 1;
						const bool zero = decorator == 2;
						const uint8_t bytes[] = {
							0x62, 0xf1, 0x65 | (w << 7),
							0x08 | (ll << 5) | (broadcast << 4) |
								(zero << 7) | masked,
							opcodes[op], memory ? 0x13 : 0xd4,
						};
						const uint8_t *code = bytes;
						size_t left = sizeof(bytes);
						uint64_t address = 0x1000;
						if (!cs_disasm_iter(handle, &code, &left, &address, insn) ||
						    left || insn->id != ids[op][w])
							goto failure;
						const cs_x86 *x = &insn->detail->x86;
						const cs_x86_op *dst = &x->operands[att ? 2 : 0];
						const cs_x86_op *mask = &x->operands[att ? 3 : 1];
						const cs_x86_op *src = &x->operands[1 + (!att && masked)];
						const cs_x86_op *rm = &x->operands[att ? 0 : 2 + masked];
						const x86_reg last = memory ? base : rm_reg;
						cs_regs reads, writes;
						uint8_t nr, nw;
						if (x->op_count == 3 + masked && !x->eflags &&
						    dst->type == X86_OP_REG && dst->reg == dst_reg &&
						    dst->access == (CS_AC_WRITE | (merge ? CS_AC_READ : 0)) &&
						    (!masked || (mask->type == X86_OP_REG &&
								 mask->reg == X86_REG_K1 &&
								 mask->access == CS_AC_READ &&
								 mask->avx_zero_opmask == zero)) &&
						    src->type == X86_OP_REG && src->reg == src_reg &&
						    src->access == CS_AC_READ && rm->access == CS_AC_READ &&
						    (memory ? rm->type == X86_OP_MEM && rm->mem.base == base
							    : rm->type == X86_OP_REG && rm->reg == rm_reg) &&
						    cs_regs_access(handle, insn, reads, &nr, writes, &nw) == CS_ERR_OK &&
						    nr == 2 + masked + merge && nw == 1 && writes[0] == dst_reg) {
							unsigned at = 0;
							if (att) {
								if (reads[at++] != last || reads[at++] != src_reg ||
								    (merge && reads[at++] != dst_reg) ||
								    (masked && reads[at++] != X86_REG_K1))
									goto failure;
							} else {
								if ((merge && reads[at++] != dst_reg) ||
								    (masked && reads[at++] != X86_REG_K1) ||
								    reads[at++] != src_reg || reads[at] != last)
									goto failure;
							}
							continue;
						}
					failure:
						fprintf(stderr,
							"EVEX logical access mode=%u AT&T=%u bytes=62f1%02x%02x%02x%02x\n",
							mode, att, bytes[2], bytes[3], bytes[4], bytes[5]);
						goto done;
					}
				}
			}
		}
	}
	result = true;
done:
	cs_free(insn, 1);
	return result;
}
#endif


#ifndef CAPSTONE_X86_REDUCE
static bool check_evex_float_arithmetic(csh handle, cs_mode mode, bool att)
{
	const unsigned opcodes[] = { 0x58, 0x5c, 0x59, 0x5e };
	const unsigned ids[][4] = {
		{ X86_INS_VADDPS, X86_INS_VADDPD, X86_INS_VADDSS, X86_INS_VADDSD },
		{ X86_INS_VSUBPS, X86_INS_VSUBPD, X86_INS_VSUBSS, X86_INS_VSUBSD },
		{ X86_INS_VMULPS, X86_INS_VMULPD, X86_INS_VMULSS, X86_INS_VMULSD },
		{ X86_INS_VDIVPS, X86_INS_VDIVPD, X86_INS_VDIVSS, X86_INS_VDIVSD },
	};
	const x86_reg vectors[] = { X86_REG_XMM0, X86_REG_YMM0, X86_REG_ZMM0 };
	const x86_reg base = mode == CS_MODE_64 ? X86_REG_RBX : X86_REG_EBX;
	cs_insn *insn = cs_malloc(handle);
	if (!insn)
		return false;
	bool result = false;
	for (unsigned op = 0; op < sizeof(opcodes) / sizeof(opcodes[0]); ++op) {
		for (unsigned pp = 0; pp < 4; ++pp) {
			const bool scalar = pp >= 2;
			const unsigned widths = scalar ? 1 : 3;
			for (unsigned shape = 0; shape < 3 * widths + 4; ++shape) {
				const bool rounded = shape >= 3 * widths;
				const unsigned form = shape / widths;
				const bool memory = !rounded && form != 0;
				const bool broadcast = memory && form == 2;
				if (scalar && broadcast)
					continue;
				const unsigned rc = rounded ? shape - 3 * widths : shape % widths;
				const unsigned width = rounded ? (scalar ? 0 : 2) : rc;
				const x86_reg dst = vectors[width] + 2;
				const x86_reg src = vectors[width] + 3;
				const x86_reg rm = vectors[width] + 4;
				for (unsigned zero = 0; zero < 2; ++zero) {
					const uint8_t bytes[] = {
						0x62, 0xf1, 0x64 | ((pp & 1) << 7) | pp,
						0x09 | (rc << 5) | ((rounded || broadcast) << 4) | (zero << 7),
						opcodes[op], memory ? 0x13 : 0xd4,
					};
					const uint8_t *code = bytes;
					size_t left = sizeof(bytes);
					uint64_t address = 0x1000;
					if (!cs_disasm_iter(handle, &code, &left, &address, insn) ||
					    left || insn->id != ids[op][pp])
						goto mismatch;
					const cs_x86 *x = &insn->detail->x86;
					const cs_x86_op *out = &x->operands[att ? 2 : 0];
					const cs_x86_op *mask = &x->operands[att ? 3 : 1];
					const cs_x86_op *first = &x->operands[att ? 1 : 2];
					const cs_x86_op *last = &x->operands[att ? 0 : 3];
					cs_regs reads, writes;
					uint8_t nr, nw;
					if (x->op_count == 4 && !x->eflags && x->avx_sae == rounded &&
					    out->type == X86_OP_REG && out->reg == dst &&
					    out->access == (zero ? CS_AC_WRITE : CS_AC_READ_WRITE) &&
					    mask->type == X86_OP_REG && mask->reg == X86_REG_K1 &&
					    mask->avx_zero_opmask == zero && mask->access == CS_AC_READ &&
					    first->type == X86_OP_REG && first->reg == src && first->access == CS_AC_READ &&
					    last->access == CS_AC_READ &&
					    (memory ? last->type == X86_OP_MEM && last->mem.base == base
						    : last->type == X86_OP_REG && last->reg == rm) &&
					    cs_regs_access(handle, insn, reads, &nr, writes, &nw) == CS_ERR_OK &&
					    nr == 4 - zero && nw == 1 && writes[0] == dst) {
						unsigned at = 0;
						const x86_reg last_reg = memory ? base : rm;
						if (att) {
							if (reads[at++] != last_reg || reads[at++] != src ||
							    (!zero && reads[at++] != dst) || reads[at] != X86_REG_K1)
								goto mismatch;
						} else {
							if ((!zero && reads[at++] != dst) || reads[at++] != X86_REG_K1 ||
							    reads[at++] != src || reads[at] != last_reg)
								goto mismatch;
						}
						continue;
					}
				mismatch:
					fprintf(stderr,
						"EVEX floating arithmetic access mode=%u AT&T=%u bytes=62f1%02x%02x%02x%02x\n",
						mode, att, bytes[2], bytes[3], bytes[4], bytes[5]);
					goto done;
				}
			}
		}
	}
	result = true;
done:
	cs_free(insn, 1);
	return result;
}
#endif

#ifndef CAPSTONE_X86_REDUCE
static bool check_evex_arithmetic_rounding(csh handle, cs_mode mode, bool att)
{
	const unsigned opcodes[] = { 0x58, 0x5c, 0x59, 0x5e };
	const unsigned ids[][2] = {
		{ X86_INS_VADDPS, X86_INS_VADDPD },
		{ X86_INS_VSUBPS, X86_INS_VSUBPD },
		{ X86_INS_VMULPS, X86_INS_VMULPD },
		{ X86_INS_VDIVPS, X86_INS_VDIVPD },
	};
	const x86_avx_rm rounding[] = {
		X86_AVX_RM_RN, X86_AVX_RM_RD, X86_AVX_RM_RU, X86_AVX_RM_RZ,
	};
	cs_insn *insn = cs_malloc(handle);
	if (!insn)
		return false;
	bool result = false;
	for (unsigned op = 0; op < sizeof(opcodes) / sizeof(opcodes[0]); ++op) {
		for (unsigned pd = 0; pd < 2; ++pd) {
			for (unsigned rc = 0; rc < 4; ++rc) {
				const uint8_t bytes[] = {
					0x62, 0xf1, 0x64 | (pd << 7) | pd,
					0x18 | (rc << 5), opcodes[op], 0xd4,
				};
				const uint8_t *code = bytes;
				size_t size = sizeof(bytes);
				uint64_t address = 0x1000;
				if (cs_disasm_iter(handle, &code, &size, &address, insn) &&
				    !size && insn->id == ids[op][pd]) {
					const cs_x86 *x = &insn->detail->x86;
					const cs_x86_op *dst = &x->operands[att ? 2 : 0];
					const cs_x86_op *src = &x->operands[1];
					const cs_x86_op *rm = &x->operands[att ? 0 : 2];
					cs_regs reads, writes;
					uint8_t nr, nw;
					if (x->op_count == 3 && x->avx_sae &&
					    x->avx_rm == rounding[rc] &&
					    dst->type == X86_OP_REG && dst->reg == X86_REG_ZMM2 &&
					    dst->access == CS_AC_WRITE &&
					    src->type == X86_OP_REG && src->reg == X86_REG_ZMM3 &&
					    src->access == CS_AC_READ &&
					    rm->type == X86_OP_REG && rm->reg == X86_REG_ZMM4 &&
					    rm->access == CS_AC_READ &&
					    cs_regs_access(handle, insn, reads, &nr, writes, &nw) == CS_ERR_OK &&
					    nr == 2 && nw == 1 && writes[0] == X86_REG_ZMM2 &&
					    reads[0] == (att ? X86_REG_ZMM4 : X86_REG_ZMM3) &&
					    reads[1] == (att ? X86_REG_ZMM3 : X86_REG_ZMM4))
						continue;
				}
				fprintf(stderr,
					"EVEX unmasked rounding access width=%u AT&T=%u bytes=62f1%02x%02x%02x%02x\n",
					mode, att, bytes[2], bytes[3], bytes[4], bytes[5]);
				goto done;
			}
		}
	}
	result = true;
done:
	cs_free(insn, 1);
	return result;
}
#endif

#ifndef CAPSTONE_X86_REDUCE
static bool check_evex_shuffle_access(csh handle, cs_mode mode, bool att)
{
	const x86_reg vectors[] = { X86_REG_XMM0, X86_REG_YMM0, X86_REG_ZMM0 };
	const x86_reg base = mode == CS_MODE_64 ? X86_REG_RBX : X86_REG_EBX;
	cs_insn *insn = cs_malloc(handle);
	if (!insn)
		return false;
	bool result = false;
	for (unsigned w = 0; w < 2; ++w) {
		for (unsigned shape = 0; shape < 9; ++shape) {
			const unsigned ll = shape % 3;
			const bool memory = shape >= 3;
			const bool broadcast = shape >= 6;
			const x86_reg dst = vectors[ll] + 3;
			const x86_reg src = vectors[ll] + 2;
			const x86_reg rm = memory ? base : vectors[ll] + 5;
			for (unsigned mask = 0; mask < 3; ++mask) {
				const bool merging = mask == 1;
				const bool zero = mask == 2;
				const uint8_t bytes[] = {
					0x62,
					0xf1,
					w ? 0xed : 0x6c,
					0x08 | (ll << 5) | (broadcast << 4) |
						(mask != 0) | (zero << 7),
					0xc6,
					memory ? 0x1b : 0xdd,
					0xff,
				};
				const uint8_t *code = bytes;
				size_t left = sizeof(bytes);
				uint64_t address = 0x1000;
				if (!cs_disasm_iter(handle, &code, &left,
						    &address, insn) ||
				    left ||
				    insn->id != (w ? X86_INS_VSHUFPD :
						     X86_INS_VSHUFPS))
					goto mismatch;

				const cs_x86 *x = &insn->detail->x86;
				const cs_x86_op *out =
					&x->operands[att ? 3 : 0];
				const cs_x86_op *k = &x->operands[att ? 4 : 1];
				const cs_x86_op *first =
					&x->operands[att ? 2 : 1 + (mask != 0)];
				const cs_x86_op *last =
					&x->operands[att ? 1 : 2 + (mask != 0)];
				const cs_x86_op *imm =
					&x->operands[att ? 0 : 3 + (mask != 0)];
				cs_regs reads, writes;
				uint8_t nr, nw;
				if (x->op_count != 4 + (mask != 0) ||
				    x->eflags || out->type != X86_OP_REG ||
				    out->reg != dst ||
				    out->access != (merging ? CS_AC_READ_WRITE :
							      CS_AC_WRITE) ||
				    (mask && (k->type != X86_OP_REG ||
					      k->reg != X86_REG_K1 ||
					      k->access != CS_AC_READ ||
					      k->avx_zero_opmask != zero)) ||
				    first->type != X86_OP_REG ||
				    first->reg != src ||
				    first->access != CS_AC_READ ||
				    last->access != CS_AC_READ ||
				    (memory ? last->type != X86_OP_MEM ||
						      last->mem.base != rm :
					      last->type != X86_OP_REG ||
						      last->reg != rm) ||
				    imm->type != X86_OP_IMM || imm->access ||
				    imm->imm != 0xff ||
				    cs_regs_access(handle, insn, reads, &nr,
						   writes, &nw) != CS_ERR_OK ||
				    nr != 2 + (mask != 0) + merging ||
				    nw != 1 || writes[0] != dst)
					goto mismatch;
				unsigned at = 0;
				if (att) {
					if (reads[at++] != rm ||
					    reads[at++] != src ||
					    (merging && reads[at++] != dst) ||
					    (mask && reads[at] != X86_REG_K1))
						goto mismatch;
				} else if ((merging && reads[at++] != dst) ||
					   (mask &&
					    reads[at++] != X86_REG_K1) ||
					   reads[at++] != src ||
					   reads[at] != rm) {
					goto mismatch;
				}
				continue;
mismatch:
				fprintf(stderr,
					"EVEX shuffle access mode=%u AT&T=%u bytes=62f1%02x%02xc6%02xff\n",
					mode, att, bytes[2], bytes[3],
					bytes[5]);
				goto done;
			}
		}
	}
	result = true;
done:
	cs_free(insn, 1);
	return result;
}

static bool check_evex_getexp_access(csh handle, cs_mode mode, bool att)
{
	const unsigned ids[] = { X86_INS_VGETEXPPS, X86_INS_VGETEXPPD };
	const x86_reg widths[] = { X86_REG_XMM0, X86_REG_YMM0, X86_REG_ZMM0 };
	const x86_reg base = mode == CS_MODE_64 ? X86_REG_RBX : X86_REG_EBX;
	cs_insn *insn = cs_malloc(handle);
	if (!insn)
		return false;
	bool result = false;
	for (unsigned w = 0; w < 2; ++w) {
		/* Test registers, vector memory, broadcast memory and register SAE. */
		for (unsigned form = 0; form < 10; ++form) {
			const unsigned ll = form % 3;
			const bool sae = form == 9;
			const bool memory = form >= 3 && !sae;
			const bool broadcast = form >= 6 && memory;
			const unsigned width = sae ? 2 : ll;
			const x86_reg dst = widths[width] + 2;
			const x86_reg src = memory ? base : widths[width] + 4;
			for (unsigned mask = 0; mask < 3; ++mask) {
				const bool merging = mask == 1;
				const bool zero = mask == 2;
				const uint8_t bytes[] = {
					0x62, 0xf2, 0x7d | (w << 7),
					0x08 | (ll << 5) | ((sae || broadcast) << 4) |
					       (mask != 0) | (zero << 7),
					0x42, memory ? 0x13 : 0xd4,
				};
				const uint8_t *code = bytes;
				const uint8_t expected[] = { 16, 32, 64 };
				size_t left = sizeof(bytes);
				uint64_t address = 0x1000;
				bool decoded = cs_disasm_iter(handle, &code, &left, &address, insn);
				if (decoded && !left && insn->id == ids[w]) {
					const cs_x86 *x = &insn->detail->x86;
					const cs_x86_op *out = &x->operands[att ? 1 : 0];
					const cs_x86_op *in = &x->operands[att ? 0 : 1 + (mask != 0)];
					const cs_x86_op *k = &x->operands[att ? 2 : 1];
					cs_regs reads, writes;
					uint8_t nr, nw;
					if (x->op_count == 2 + (mask != 0) && x->avx_sae == sae &&
					    x->avx_rm == X86_AVX_RM_INVALID &&
					    out->type == X86_OP_REG && out->reg == dst &&
					    out->access == (merging ? CS_AC_READ_WRITE : CS_AC_WRITE) &&
					    out->size == expected[width] &&
					    in->access == CS_AC_READ &&
					    (memory ? in->type == X86_OP_MEM && in->mem.base == src :
						      in->type == X86_OP_REG && in->reg == src) &&
					    (!mask || (k->type == X86_OP_REG && k->reg == X86_REG_K1 &&
						       k->access == CS_AC_READ && k->avx_zero_opmask == zero)) &&
					    cs_regs_access(handle, insn, reads, &nr, writes, &nw) == CS_ERR_OK &&
					    nr == 1 + (mask != 0) + merging && nw == 1 && writes[0] == dst) {
						unsigned at = 0;
						if (att) {
							if (reads[at++] == src && (!merging || reads[at++] == dst) &&
							    (!mask || reads[at] == X86_REG_K1))
								continue;
						} else if ((!merging || reads[at++] == dst) &&
							   (!mask || reads[at++] == X86_REG_K1) && reads[at] == src) {
							continue;
						}
					}
				}
				fprintf(stderr, "EVEX packed GETEXP access mode=%u AT&T=%u bytes=62f2%02x%02x42%02x\n",
					mode, att, bytes[2], bytes[3], bytes[5]);
				goto done;
			}
		}
	}
	result = true;
done:
	cs_free(insn, 1);
	return result;
}
#endif

#ifndef CAPSTONE_X86_REDUCE
static bool check_scatter_access(csh handle, cs_mode mode, bool att)
{
	static const unsigned ids[4][2] = {
		{ X86_INS_VPSCATTERDD, X86_INS_VPSCATTERDQ },
		{ X86_INS_VPSCATTERQD, X86_INS_VPSCATTERQQ },
		{ X86_INS_VSCATTERDPS, X86_INS_VSCATTERDPD },
		{ X86_INS_VSCATTERQPS, X86_INS_VSCATTERQPD },
	};
	static const x86_reg bank[] = { X86_REG_XMM0, X86_REG_YMM0,
					X86_REG_ZMM0 };
	const x86_reg base = mode == CS_MODE_64 ? X86_REG_RCX : X86_REG_ECX;
	cs_insn *insn = cs_malloc(handle);
	if (!insn)
		return false;
	bool ok = true;
	for (unsigned form = 0; form < 24; ++form) {
		const unsigned opcode = form / 6, w = form / 3 % 2,
			       ll = form % 3;
		const bool qindex = opcode & 1;
		const x86_reg src = bank[ll - (ll && qindex && !w)] + 2;
		const x86_reg index = bank[ll - (ll && !qindex && w)] + 4;
		const uint8_t bytes[] = { 0x62,
					  0xf2,
					  0x7d | (w << 7),
					  0x0b | (ll << 5),
					  0xa0 + opcode,
					  0x54,
					  0xa1,
					  1 };
		const uint8_t *code = bytes;
		size_t left = sizeof(bytes);
		uint64_t address = 0x1000;
		if (!cs_disasm_iter(handle, &code, &left, &address, insn) ||
		    left || insn->id != ids[opcode][w]) {
			fprintf(stderr,
				"scatter decode mode=%u AT&T=%u form=%u\n",
				mode, att, form);
			ok = false;
			continue;
		}
		const cs_x86 *x = &insn->detail->x86;
		const cs_x86_op *data = NULL, *memory = NULL, *mask = NULL;
		for (unsigned i = 0; i < x->op_count; ++i) {
			const cs_x86_op *op = &x->operands[i];
			if (op->type == X86_OP_MEM)
				memory = op;
			else if (op->type == X86_OP_REG && op->reg == src)
				data = op;
			else if (op->type == X86_OP_REG &&
				 op->reg == X86_REG_K3)
				mask = op;
		}
		cs_regs reads, writes;
		uint8_t nr = 0, nw = 0;
		const cs_err status =
			cs_regs_access(handle, insn, reads, &nr, writes, &nw);
		unsigned present = 0;
		for (unsigned i = 0; i < nr; ++i)
			present |= (reads[i] == src) |
				   ((reads[i] == X86_REG_K3) << 1) |
				   ((reads[i] == base) << 2) |
				   ((reads[i] == index) << 3);
		if (x->op_count != 3 || !data || !memory || !mask ||
		    data->access != CS_AC_READ ||
		    mask->access != CS_AC_READ_WRITE ||
		    memory->access != CS_AC_WRITE || memory->mem.base != base ||
		    memory->mem.index != index || memory->mem.scale != 4 ||
		    memory->mem.disp != (4 << w) || status != CS_ERR_OK ||
		    nr != 4 || present != 15 || nw != 1 ||
		    writes[0] != X86_REG_K3) {
			fprintf(stderr,
				"scatter effects mode=%u AT&T=%u form=%u %s %s memory=%u mask=%u source=%u regs=%u/%u\n",
				mode, att, form, insn->mnemonic, insn->op_str,
				memory ? memory->access : 0,
				mask ? mask->access : 0,
				data ? data->access : 0, nr, nw);
			ok = false;
		}
	}
	cs_free(insn, 1);
	return ok;
}

static bool check_gather_access(csh handle, cs_mode mode, bool att)
{
	static const unsigned ids[4][2] = {
		{ X86_INS_VPGATHERDD, X86_INS_VPGATHERDQ },
		{ X86_INS_VPGATHERQD, X86_INS_VPGATHERQQ },
		{ X86_INS_VGATHERDPS, X86_INS_VGATHERDPD },
		{ X86_INS_VGATHERQPS, X86_INS_VGATHERQPD },
	};
	static const x86_reg vector_bank[] = {
		X86_REG_XMM0, X86_REG_YMM0, X86_REG_ZMM0,
	};
	cs_insn *insn = cs_malloc(handle);
	if (!insn)
		return false;
	const x86_reg base = mode == CS_MODE_64 ? X86_REG_RCX : X86_REG_ECX;
	bool ok = true;
	for (unsigned evex = 0; evex < 2; ++evex) {
		for (unsigned opcode = 0; opcode < 4; ++opcode) {
			for (unsigned w = 0; w < 2; ++w) {
				for (unsigned ll = 0; ll <= 1 + evex; ++ll) {
					const uint8_t e[] = {0x62, 0xf2, (uint8_t)(0x7d | (w << 7)),
						(uint8_t)(0x0b | (ll << 5)), (uint8_t)(0x90 + opcode),
						0x54, 0xa1, 1};
					const uint8_t v[] = {0xc4, 0xe2, (uint8_t)(0x49 | (w << 7) | (ll << 2)),
						(uint8_t)(0x90 + opcode), 0x54, 0xa1, 1};
					const uint8_t *code = evex ? e : v;
					size_t left = evex ? sizeof(e) : sizeof(v);
					uint64_t address = 0x1000;
					const unsigned indices_wide = opcode & 1;
					const unsigned dest_bank = ll - (ll != 0 && indices_wide && !w);
					const unsigned index_bank = ll - (ll != 0 && !indices_wide && w);
					const x86_reg dst = (x86_reg)(vector_bank[dest_bank] + 2);
					const x86_reg index = (x86_reg)(vector_bank[index_bank] + 4);
					const x86_reg mask = evex ? X86_REG_K3 : (x86_reg)(vector_bank[dest_bank] + 6);
					if (!cs_disasm_iter(handle, &code, &left, &address, insn) ||
					    left || insn->id != ids[opcode][w]) {
						fprintf(stderr, "gather decode mode=%u AT&T=%u EVEX=%u opcode=%u W=%u L=%u\n",
							mode, att, evex, opcode, w, ll);
						ok = false;
						continue;
					}

					const cs_x86 *x = &insn->detail->x86;
					const cs_x86_op *dest = NULL, *memory = NULL, *mask_op = NULL;
					for (unsigned i = 0; i < x->op_count; ++i) {
						const cs_x86_op *op = &x->operands[i];
						if (op->type == X86_OP_MEM)
							memory = op;
						if (op->type == X86_OP_REG && op->reg == dst)
							dest = op;
						if (op->type == X86_OP_REG) {
							if (op->reg == mask)
								mask_op = op;
						}
					}
					cs_regs reads, writes;
					uint8_t nr = 0, nw = 0;
					if (x->op_count != 3 || !dest || !memory || !mask_op ||
					    dest->access != CS_AC_READ_WRITE || mask_op->access != CS_AC_READ_WRITE ||
					    memory->access != CS_AC_READ || memory->mem.base != base ||
					    memory->mem.index != index || memory->mem.scale != 4 ||
					    memory->mem.disp != (evex ? (4 << w) : 1) ||
					    x->disp != memory->mem.disp ||
					    cs_regs_access(handle, insn, reads, &nr, writes, &nw) != CS_ERR_OK ||
					    nr != 4 || nw != 2) {
						fprintf(stderr, "gather effects mode=%u AT&T=%u EVEX=%u opcode=%u W=%u L=%u op=%u dest=%u memory=%u mask=%u regs=%u/%u addr=%u:%u:%d:%lld\n",
							mode, att, evex, opcode, w, ll, x->op_count,
							dest ? dest->access : 0, memory ? memory->access : 0,
							mask_op ? mask_op->access : 0, nr, nw,
							memory ? memory->mem.base : 0, memory ? memory->mem.index : 0,
							memory ? memory->mem.scale : 0,
							(long long)(memory ? memory->mem.disp : 0));
						ok = false;
						continue;
					}
					const unsigned writes_mask = (writes[0] == dst && writes[1] == mask) ||
								     (writes[0] == mask && writes[1] == dst);
					unsigned present = 0;
					for (unsigned i = 0; i < nr; ++i)
						present |= (reads[i] == dst) | ((reads[i] == mask) << 1) |
							   ((reads[i] == base) << 2) | ((reads[i] == index) << 3);
					if (!writes_mask || present != 15) {
						fprintf(stderr, "gather register lists mode=%u AT&T=%u EVEX=%u opcode=%u W=%u L=%u\n",
							mode, att, evex, opcode, w, ll);
						ok = false;
					}
				}
			}
		}
	}
	cs_free(insn, 1);
	return ok;
}
#endif

int main(void)
{
	if (cs_support(CS_SUPPORT_DIET))
		return 0;
	csh handle;
	if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK)
		return 1;
	if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) {
		cs_close(&handle);
		return 1;
	}
	bool success = check_implicit_copies(handle) && check_test_operands() &&
		       check_scalar_move_flags() &&
		       check_scalar_segment_reads() &&
		       check_vector_compare_flags() &&
		       check_near_indirect_access(handle) && check_vzero_access(handle) &&
		       check_timestamp_writes(handle);
	cs_close(&handle);
#ifndef CAPSTONE_X86_REDUCE
	for (unsigned m = 0; m < 2; ++m) {
		const cs_mode mode = m ? CS_MODE_64 : CS_MODE_32;
		if (cs_open(CS_ARCH_X86, mode, &handle) != CS_ERR_OK)
			return 1;
		cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
		success &= check_evex_float_compare(handle, mode, false);
		success &= check_evex_test_mask(handle, mode, false);
		success &= check_evex_logical_access(handle, mode, false);
		success &= check_evex_float_arithmetic(handle, mode, false);
		success &= check_evex_arithmetic_rounding(handle, mode, false);
		success &= check_evex_shuffle_access(handle, mode, false);
		success &= check_evex_getexp_access(handle, mode, false);
		success &= check_scatter_access(handle, mode, false);
		success &= check_gather_access(handle, mode, false);
#ifndef CAPSTONE_X86_ATT_DISABLE
		cs_option(handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_ATT);
		success &= check_evex_float_compare(handle, mode, true);
		success &= check_evex_test_mask(handle, mode, true);
		success &= check_evex_logical_access(handle, mode, true);
		success &= check_evex_float_arithmetic(handle, mode, true);
		success &= check_evex_arithmetic_rounding(handle, mode, true);
		success &= check_evex_shuffle_access(handle, mode, true);
		success &= check_evex_getexp_access(handle, mode, true);
		success &= check_scatter_access(handle, mode, true);
		success &= check_gather_access(handle, mode, true);
#endif
		cs_close(&handle);
	}
#endif
	return success ? 0 : 1;
}
