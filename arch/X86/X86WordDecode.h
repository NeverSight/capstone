/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

/* Decode the default output of x86 instructions from the tables in
 * X86WordTemplate.h. X86WordDecoder.c includes this file for each mode with
 *
 *   X86_TABLES         name of the generated tables and of their type
 *   X86_FUNCTION(name) name of a function defined here
 *   X86_WIDE           whether it is 64-bit mode
 *
 * An instruction's length is all that the next one has to wait for, so it
 * comes first, before any text or operand stores. The text and detail
 * readers outline legacy prefixes and VEX misses. The ID reader has
 * separate length/ID plans and falls back to the original trees. */

WORD_INLINE const struct X86_TABLES *X86_FUNCTION(tables)(void)
{
	return (const struct X86_TABLES *)word_opaque(&X86_TABLES);
}

WORD_INLINE void X86_FUNCTION(split)(const struct X86_TABLES *tables,
				     const uint8_t *code, uint64_t bytes,
				     uint32_t opcode_at, uint32_t root,
				     uint64_t prefixes, x86_word_parts *parts)
{
	x86_split((const uint32_t *)word_table(tables->opcodes),
		  (const uint64_t *)word_table(tables->modrm),
		  (const uint64_t *)word_table(tables->sib), code, bytes,
		  opcode_at, root, prefixes, parts);
}

/* The generated primary plan includes the immediate size, ModR/M flag
 * and a checked output row. No SIB or immediate lookup is needed to
 * decide whether the writer can commit. */
WORD_INLINE const x86_word_row *
X86_FUNCTION(parse)(const struct X86_TABLES *tables, const uint8_t *code,
		    x86_word_parts *parts, x86_word_encoding *encoding,
		    enum x86_output output, uint16_t *choice_out)
{
	const uint32_t *plans = X86_WIDE ? x86_scan64.output_plans :
					   x86_scan32.output_plans;
	const uint16_t *rows = X86_WIDE ? x86_scan64.output_rows :
					  x86_scan32.output_rows;
	const uint64_t *modrms = (const uint64_t *)word_table(tables->modrm),
		       *sibs = (const uint64_t *)word_table(tables->sib);
	uint64_t bytes;
	memcpy(&bytes, code, 8);
	const uint32_t first = (uint32_t)bytes;
	const bool extended = X86_WIDE && (first & 0xf0) == 0x40;
	const uint64_t behind = bytes >> 8;
	bytes = WORD_CHOICE(extended) ? behind : bytes;
	const bool escaped = (bytes & 0xff) == 0x0f;
	const uint32_t root = WORD_CHOICE(escaped) ? 256 + (bytes >> 8 & 255) :
						     bytes & 255;
	const uint32_t base = WORD_CHOICE(extended) ? ((first & 15) + 1) * 512 :
						      0;
	const uint32_t entry = plans[base + root];
	if (WORD_UNLIKELY(!entry))
		return NULL;
	/* Keep the opcode bytes intact. The same address window used to
	 * choose the row also supplies both bytes for public detail. */
#if X86_WIDE && defined(WORD_NEON)
	const uint32_t fields = WORD_CHOICE(escaped) ? (uint32_t)(bytes >> 16) :
						       (uint32_t)(bytes >> 8);
#else
	const uint32_t fields = (uint32_t)(bytes >> (escaped ? 16 : 8));
#endif
	const uint8_t key = x86_row_key((uint8_t)fields);
	const uint16_t choice = rows[(entry >> 16) + (key & (entry >> 8))];
	if (WORD_UNLIKELY(!choice || (output == X86_DETAIL &&
				      (choice & X86_ROW_TEXT_ONLY))))
		return NULL;
	uint64_t address = x86_address(modrms, sibs, fields);
	address = WORD_CHOICE(entry & X86_OPCODE_MODRM) ? address :
							  X86_ADDRESS_NONE;
	const uint32_t at =
		1 + extended + escaped + X86_ADDRESS_LENGTH(address);
	const uint32_t rex = WORD_CHOICE(extended) ? (first & 15) + 16 : 0;
	const uint32_t size = entry >> 4 & 15;
	parts->root = root;
	parts->address = address;
	parts->opcode_at = extended + escaped;
	parts->has_sib = (uint32_t)(address >> 63);
	parts->modrm = fields & 0xff & (0 - (entry & X86_OPCODE_MODRM));
	parts->sib = (fields >> 8) & 0xff & (0 - parts->has_sib);
	parts->immediate_at = at;
	parts->immediate_size = size;
	parts->length = at + size;
	parts->word = (uint32_t)address |
		      (X86_WIDE ? tables->rex[rex] & address >> 32 : 0);
	encoding->prefix = 0;
	encoding->opcode = (uint32_t)bytes & (escaped ? 0xffffu : 0xffu);
	encoding->rex = extended ? first & 0xff : 0;
	*choice_out = choice;
	return tables->word_rows + (choice & X86_ROW_INDEX);
}

/* Split an instruction with any prefixes the tables have rows for. */
WORD_INLINE bool X86_FUNCTION(parse_prefixed)(const struct X86_TABLES *tables,
					      const uint8_t *code,
					      x86_word_parts *parts,
					      x86_word_encoding *encoding)
{
	uint32_t at = 0, segment = 0, repeat = 0, opsize = 0, adsize = 0;
	uint32_t prefix = 0, rex = 0, padded = 0;
	/* Two prefixes of a kind are for the ordinary decoder, except for the
	 * operand size, which pads instructions. */
	for (;; ++at) {
		/* There must be room for the opcode within the 15-byte limit. */
		if (at == 15)
			return false;
		const uint8_t byte = code[at];
		uint32_t *kind, value, shift;
		switch (byte) {
		case 0xf3:
		case 0xf2:
		case 0xf0:
			kind = &repeat;
			value = byte == 0xf0 ? 3 : 0xf4 - byte;
			shift = 0;
			break;
		case 0x2e:
		case 0x36:
		case 0x3e:
		case 0x26:
			kind = &segment;
			value = byte == 0x26 ? 4 : (byte - 0x26u) >> 3;
			shift = 8;
			break;
		case 0x64:
		case 0x65:
			kind = &segment;
			value = byte - 0x64u + 5;
			shift = 8;
			break;
		case 0x66:
			kind = &opsize;
			value = 1;
			shift = 16;
			break;
		case 0x67:
			if (!X86_WIDE)
				return false;
			kind = &adsize;
			value = 1;
			shift = 24;
			break;
		default:
			goto opcode;
		}
		if (*kind && byte != 0x66)
			return false;
		padded |= *kind;
		*kind = value;
		prefix |= (uint32_t)byte << shift;
	}
opcode:
	if (X86_WIDE && (code[at] & 0xf0) == 0x40)
		rex = code[at++];
	if (at == 15)
		return false;
	uint32_t map = X86_MAP_ONE_BYTE, opcode = code[at];
	if (opcode == 0x0f) {
		map = X86_MAP_0F;
		opcode |= (uint32_t)code[++at] << 8;
		if (code[at] == 0x38 || code[at] == 0x3a) {
			map = code[at] == 0x38 ? X86_MAP_0F38 : X86_MAP_0F3A;
			opcode |= (uint32_t)code[++at] << 16;
		}
	}
	if (at >= 15)
		return false;
	const uint32_t root = map << 8 | code[at];
	if (tables->opcodes[root] & X86_OPCODE_OTHER ||
	    (padded && map > X86_MAP_0F))
		return false;
	uint64_t bytes;
	memcpy(&bytes, code + at, 8);
	X86_FUNCTION(split)(tables, code, bytes, at, root,
			    tables->rex[rex ? (rex & 15) + 16 : 0] |
				    segment << X86_WORD_SEGMENT |
				    opsize << X86_WORD_OPSIZE |
				    repeat << X86_WORD_REPEAT |
				    adsize << X86_WORD_ADSIZE,
			    parts);
	encoding->prefix = prefix;
	encoding->opcode = opcode;
	encoding->rex = rex;
	/* A segment without an address can be a branch hint. */
	return parts->length <= 15 &&
	       (!segment || (parts->word >> X86_WORD_MEMORY & 1));
}

/* Split a bare VEX prefix. With a direct output request, publish a row
 * only for choices which can use the ordinary fixed-size writer. */
WORD_INLINE bool X86_FUNCTION(parse_vex)(const struct X86_TABLES *tables,
					 const uint8_t *code,
					 x86_word_parts *parts,
					 x86_word_encoding *encoding,
					 const x86_word_row **direct,
					 uint16_t *choice_out, bool three)
{
	const uint32_t at = 2 + three;
	/* Supply the implied map and complemented extension bits of C5. */
	const uint32_t second = three ? code[1] : (code[1] & 0x80) | 0x61,
		       third = three ? code[2] : code[1] & 0x7f,
		       map = second & 31;
	/* In 32-bit mode these bytes begin another instruction unless the
	 * second one looks like a register, and the fields have fewer bits. */
	if (!X86_WIDE &&
	    ((second & 0xe0) != 0xe0 || !(third & 0x40) || code[1] < 0xc0))
		return false;
	if (map - 1 > 2)
		return false;
	const uint32_t root = (X86_MAP_VEX_0F + map - 1) << 8 | code[at];
	uint64_t bytes;
	memcpy(&bytes, code + at, 8);
	if (direct) {
		const unsigned selector = (third & 7) | ((third >> 4) & 8) |
					  (((bytes & 0xc000) != 0xc000) << 4);
		const unsigned index = root - 256 * X86_MAP_VEX_0F;
		const uint16_t choice =
			x86_scan64.vex_rows[index * 32 + selector];
		if (!choice ||
		    ((choice & X86_VEX_ZERO_SECOND) && (third & 0x78) != 0x78))
			return false;
		*choice_out = choice;
		*direct = tables->word_rows + (choice & X86_ROW_INDEX);
	} else if (tables->opcodes[root] & X86_OPCODE_OTHER)
		return false;
	/* VEX uses the extension bits of REX, not its presence bits. */
	const uint32_t rex = ((~second >> 5) & 7) | ((third >> 4) & 8);
	const uint32_t present = (1u << (X86_WORD_RM + 4)) |
				 (1u << (X86_WORD_REG + 4));
	const uint64_t prefixes = (tables->rex[16 + rex] & ~present) |
				  (third & 3) << X86_WORD_REPEAT |
				  (uint64_t)(~third >> 3 & 15)
					  << X86_WORD_SECOND |
				  (uint64_t)(third >> 2 & 1) << X86_WORD_LENGTH;
	X86_FUNCTION(split)(tables, code, bytes, at, root, prefixes, parts);
	encoding->prefix = 0;
	encoding->opcode = code[0] | (uint32_t)code[1] << 8 |
			   (three ? (uint32_t)code[2] << 16 : 0);
	encoding->rex = X86_WIDE ? 0x40 | rex : 0;
	return true;
}

/* The number of a control word. */
WORD_INLINE uint64_t X86_FUNCTION(number)(uint64_t control, const uint8_t *code,
					  const x86_word_parts *parts,
					  int64_t disp, uint64_t next)
{
	const uint32_t left = X86_CONTROL_LEFT(control),
		       narrow = X86_CONTROL_NARROW(control);
	uint64_t raw;
	memcpy(&raw, code + parts->immediate_at, 8);
	uint64_t number = (uint64_t)((int64_t)(raw << left) >> left);
	number = WORD_CHOICE(control & X86_CONTROL_IMMEDIATE) ? number : 0;
	number = WORD_CHOICE(control & X86_CONTROL_DISP) ? (uint64_t)disp :
							   number;
	next = WORD_CHOICE(control & X86_CONTROL_TARGET) ? next : 0;
	return (number + next) << narrow >> narrow;
}

/* True if neither a base nor an index is in front of the displacement. */
WORD_INLINE uint32_t X86_FUNCTION(is_absolute)(const x86_word_parts *parts)
{
	return (uint32_t)((parts->address & X86_ADDRESS_ABSOLUTE) != 0) &
	       (uint32_t)~(parts->word >> (X86_WORD_INDEX + 3)) & 1;
}

/* Write the displacement of an address or another number. */
WORD_INLINE char *X86_FUNCTION(put_number)(char *to, uint64_t number,
					   uint32_t style, uint32_t absolute)
{
	/* An address alone has no sign. */
	style = WORD_CHOICE(absolute) ? X86_STYLE_ZERO : style;
	if (!X86_WIDE)
		number = WORD_CHOICE(absolute) ? (uint32_t)number : number;
	return x86_put_number(to, number, style);
}

/* Write the text of a special row piece by piece. */
WORD_INLINE void X86_FUNCTION(put_pieces)(char *to,
					  const struct X86_TABLES *tables,
					  const x86_word_row *row,
					  const uint8_t *code,
					  const x86_word_parts *parts,
					  int64_t disp, uint64_t next)
{
	char *const end = to + sizeof(((cs_insn *)0)->op_str);
	const x86_word_piece *piece = &tables->word_pieces[row->more];
	for (; piece->kind != X86_PIECE_END; ++piece) {
		const cs_word_field field = piece->value;
		const uint32_t entry =
			field.base +
			((uint32_t)(parts->word >> (field.shift & 63)) &
			 field.mask);
		uint64_t control;
		switch (piece->kind) {
		case X86_PIECE_TEXT:
			to = word_put_text(to, tables->word_texts, entry);
			break;
		case X86_PIECE_WIDE:
			to = x86_put_wide(to, &tables->word_wides[entry]);
			break;
		case X86_PIECE_DISP:
			/* An address of 32 bits never shows riz. */
			to = X86_FUNCTION(put_number)(
				to, (uint64_t)disp,
				X86_STYLE_SUM | X86_STYLE_SIGNED,
				(parts->word >> X86_WORD_NO_BASE &
				 1) && (!(parts->word >> X86_WORD_SIB & 1) ||
					((parts->word >> X86_WORD_INDEX & 15) ==
						 4 &&
					 (!X86_WIDE ||
					  !(parts->word >> X86_WORD_SCALE & 3) ||
					  parts->word >> X86_WORD_ADSIZE & 1))));
			break;
		default: /* X86_PIECE_NUMBER */
			control = tables->word_controls[field.base];
			to = x86_put_number(
				to,
				X86_FUNCTION(number)(control, code, parts, disp,
						     next),
				(uint32_t)(control >> X86_CONTROL_STYLE));
			break;
		}
	}
	memset(to, 0, end - to);
}

WORD_INLINE void X86_FUNCTION(put_strings)(cs_insn *insn,
					   const struct X86_TABLES *tables,
					   const x86_word_row *row,
					   uint64_t word, uint64_t number,
					   uint32_t absolute,
					   enum x86_writer writer)
{
	const cs_word_text *texts =
		(const cs_word_text *)word_table(tables->word_texts);
	const x86_word_wide *wides =
		(const x86_word_wide *)word_table(tables->word_wides);
	const bool compact = x86_compact_writer(writer);
	char *to = insn->op_str;
	uint64_t slots[2];
	memcpy(slots, row->slot, 16);
	/* Each fragment writes at most 32 bytes, including speculative
	 * digits. Clear the far tail before writing and the final fragment's
	 * excess afterwards. The longest direct row is 15+31+15+22+15 bytes.
	 * Unlike a variable-length clear this does not serialize the entire
	 * tail on the last digit or call memset on every instruction. */
	enum { fragment = sizeof(x86_word_wide) };
	x86_clear_text_tail(insn);
	if (writer != X86_NO_SLOTS) {
		to = word_put_text(to, texts,
				   x86_entry((uint32_t)slots[0], word));
		to = x86_put_wide(to,
				  wides + x86_entry((uint32_t)(slots[0] >> 32),
						    word));
	}
	if (!compact)
		to = word_put_text(to, texts,
				   x86_entry((uint32_t)slots[1], word));
	if (writer != X86_PLAIN)
		to = X86_FUNCTION(put_number)(to, number,
					      (uint32_t)(row->control >>
							 X86_CONTROL_STYLE),
					      absolute);
	if (!compact)
		to = word_put_text(to, texts,
				   x86_entry((uint32_t)(slots[1] >> 32), word));
	memset(to, 0, fragment);
}

WORD_INLINE void
X86_FUNCTION(put_detail)(cs_detail *detail, const struct X86_TABLES *tables,
			 const x86_word_row *row, const uint8_t *code,
			 const x86_word_parts *parts,
			 const x86_word_encoding *encoding, int64_t disp,
			 uint64_t number, uint64_t next, enum x86_writer writer)
{
	const bool special = writer == X86_GENERAL;
	const bool compact = x86_compact_writer(writer);
	const cs_word_detail *record =
		(const cs_word_detail *)word_table(tables->word_details) +
		row->detail;
	const uint32_t *values =
		(const uint32_t *)word_table(tables->word_values);
	const char *image = (const char *)((const uint64_t *)word_table(
						   tables->word_images) +
					   row->image);
	const uint16_t *names =
		(const uint16_t *)word_table(tables->address_names);
	const uint64_t word = parts->word;
	char *const start = (char *)detail;
	char *const x86 = start + offsetof(cs_detail, x86);
	uint32_t immediate_size = parts->immediate_size,
		 disp_size = compact ? 0 : X86_ADDRESS_DISP(parts->address);
	word_put_common(detail, record, X86_BLOCK_OUTPUT);
	word_copy(x86 + X86_IMAGE_START, image,
		  offsetof(cs_x86, operands) - X86_IMAGE_START +
			  CS_WORD_COPIED_OPERANDS * sizeof(cs_x86_op));
	if (special) {
		const size_t copied =
			CS_WORD_COPIED_OPERANDS * sizeof(cs_x86_op);
		const size_t from = offsetof(cs_x86, operands) + copied;
		if (record->op_count > CS_WORD_COPIED_OPERANDS)
			memcpy(x86 + from, image + from - X86_IMAGE_START,
			       (record->op_count - CS_WORD_COPIED_OPERANDS) *
				       sizeof(cs_x86_op));
	}

	/* A nonempty address always includes a ModR/M byte. */
	uint32_t modrm_at = X86_ADDRESS_LENGTH(parts->address) ?
				    parts->opcode_at + 1 :
				    0,
		 disp_at = parts->immediate_at - disp_size,
		 immediate_at = parts->immediate_at;
	if (special && row->control & X86_CONTROL_OFFSET) {
		disp_size = immediate_size;
		disp_at = immediate_at;
		immediate_size = 0;
		disp = (int64_t)number;
	}
	disp = disp_size ? disp : 0;
	disp_at = disp_size ? disp_at : 0;
	immediate_at = immediate_size ? immediate_at : 0;
	/* Projected rows have neither legacy prefixes nor an address-size override. */
	const uint32_t wide =
		X86_WIDE && (!special || !(word >> X86_WORD_ADSIZE & 1)) ? 1 :
									   0;
	const uint32_t prefix =
		!special ? 0 :
			   (encoding->prefix & 0xffffff00u) |
				   (row->control & X86_CONTROL_REPEAT ?
					    encoding->prefix & 0xff :
					    0);
	const uint64_t first[2] = { prefix | (uint64_t)encoding->opcode << 32,
				    encoding->rex | (4u + 4 * wide) << 8 |
					    parts->modrm << 16 |
					    (compact ? 0 : parts->sib << 24) };
	memcpy(x86, first, sizeof(first));
	memcpy(x86 + offsetof(cs_x86, disp), &disp, sizeof(disp));
	if (!compact && parts->has_sib) {
		const uint32_t index = (uint32_t)(word >> X86_WORD_INDEX) & 15;
		const uint32_t index_name =
			index == 4 ? 0 : names[32 * wide + index];
		const uint32_t base_name =
			names[32 * wide +
			      ((uint32_t)(word >> X86_WORD_BASE) & 31)];
		const uint64_t scale = UINT64_C(1)
				       << (word >> X86_WORD_SCALE & 3);
		const uint64_t pair = index_name | scale << 32;
		memcpy(x86 + offsetof(cs_x86, sib_index), &pair, sizeof(pair));
		memcpy(x86 + offsetof(cs_x86, sib_base), &base_name,
		       sizeof(base_name));
	} else {
		/* Include the alignment bytes after the one-byte scale. */
		memset(x86 + offsetof(cs_x86, sib_index), 0,
		       offsetof(cs_x86, sib_base) + sizeof(x86_reg) -
			       offsetof(cs_x86, sib_index));
	}
	const uint64_t offsets = modrm_at | disp_at << 8 | disp_size << 16 |
				 immediate_at << 24 |
				 (uint64_t)immediate_size << 32;
	memcpy(x86 + offsetof(cs_x86, encoding), &offsets, 8);

#ifdef X86_WORD_WIDE_DETAIL
	/* Use each 32-bit field directly instead of unpacking it from
	 * the high half of a pair. */
	uint32_t patches[4], slots[4];
#define X86_LANE(a, i) ((a)[i])
#else
	uint64_t patches[2], slots[2];
#define X86_LANE(a, i) ((uint32_t)((a)[(i) / 2] >> (32 * ((i) % 2))))
#endif
	memcpy(patches, record->value, sizeof(patches));
	memcpy(slots, row->slot, sizeof(slots));
#define X86_PATCH(i, put) \
	do { \
		const uint32_t patch = X86_LANE(patches, i); \
		const uint32_t slot = X86_LANE(slots, i); \
		put(start + (patch >> 16), \
		    values + (patch & 0xffff) + x86_index(slot, word)); \
	} while (0)
#if defined(WORD_NEON) || defined(X86_WORD_WIDE_DETAIL)
	/* In a projected row an absent patch can only touch the first
	 * eight bytes of the spare. Clear the rest while patch values load. */
	enum { spare_head = sizeof(uint64_t) };
	if (!special)
		memset((char *)(detail->x86.operands +
				CS_WORD_COPIED_OPERANDS) +
			       spare_head,
		       0,
		       sizeof(detail->x86.operands) -
			       CS_WORD_COPIED_OPERANDS * sizeof(cs_x86_op) -
			       spare_head);
#endif
	if (writer != X86_NO_SLOTS) {
		X86_PATCH(0, x86_put_pair);
		X86_PATCH(1, x86_put_pair);
	}
	if (!compact) {
		X86_PATCH(2, x86_put_pair);
		if (writer == X86_MEMORY_PAIR) {
			const cs_word_more_patch *m =
				tables->word_more_patches + record->more;
			const uint32_t index = word >> X86_WORD_SCALE & 255;
			x86_op_mem *mem = &detail->x86.operands[2].mem;
			x86_put_pair((char *)&mem->index,
				     values + m->value.base + index);
			mem->disp = disp;
		} else
			X86_PATCH(3, x86_put_signed);
	}
#undef X86_PATCH
#undef X86_LANE
	if (writer != X86_PLAIN && writer != X86_MEMORY_PAIR)
		memcpy(start + record->number, &number, 8);
#if defined(WORD_NEON) || defined(X86_WORD_WIDE_DETAIL)
	if (!special) {
		memset(detail->x86.operands + CS_WORD_COPIED_OPERANDS, 0,
		       spare_head);
		return;
	}
#endif
	/* Unused patches target the first spare operand. Clear it and all
	 * remaining lanes just as the ordinary decoder does. */
	if (special && record->op_count > CS_WORD_COPIED_OPERANDS)
		memset(detail->x86.operands + record->op_count, 0,
		       sizeof(detail->x86.operands) -
			       record->op_count * sizeof(cs_x86_op));
	else
		memset(detail->x86.operands + CS_WORD_COPIED_OPERANDS, 0,
		       sizeof(detail->x86.operands) -
			       CS_WORD_COPIED_OPERANDS * sizeof(cs_x86_op));
	if (!special)
		return;
	const cs_word_more_patch *more =
		&tables->word_more_patches[record->more];
	for (unsigned i = 0; i < record->more_count; ++i, ++more) {
		const cs_word_field field = more->value;
		const uint32_t entry =
			field.base +
			((uint32_t)(word >> (field.shift & 63)) & field.mask);
		if (more->kind == X86_PATCH_REGISTERS)
			for (unsigned k = 0; k < field.mask; ++k) {
				const uint16_t id =
					(uint16_t)tables
						->word_values[field.base + k];
				memcpy(start + more->offset + 2 * k, &id, 2);
			}
		else if (more->kind == X86_PATCH_PAIR)
			x86_put_pair(start + more->offset, values + entry);
		else if (more->kind == X86_PATCH_SIGNED)
			x86_put_signed(start + more->offset, values + entry);
		else {
			const uint64_t value = X86_FUNCTION(
				number)(tables->word_controls[field.base], code,
					parts, disp, next);
			memcpy(start + more->offset, &value, 8);
		}
	}
}

/* No output and no cursor updates until all checks on a row have passed. */
WORD_INLINE const x86_word_row *
X86_FUNCTION(checked_row)(const struct X86_TABLES *tables,
			  const x86_word_parts *parts)
{
	const x86_word_row *row =
		(const x86_word_row *)word_table(tables->word_rows) +
		x86_find(tables->rows_root, tables->rows_nodes,
			 tables->rows_entries, parts->word, parts->root);
	if (WORD_UNLIKELY((parts->word & row->check_mask) != row->check_value))
		return NULL;
	return row;
}

WORD_INLINE void
X86_FUNCTION(emit)(cs_insn *insn, const struct X86_TABLES *tables,
		   const uint8_t *code, const x86_word_parts *parts,
		   const x86_word_encoding *encoding, uint64_t address,
		   const x86_word_row *row, enum x86_output output,
		   enum x86_writer writer)
{
	const bool compact = x86_compact_writer(writer);
	const uint64_t control = row->control;
	const int64_t disp = compact ? 0 : x86_displacement(code, parts);
	const uint64_t next = address + parts->length;
	/* writerFlags checks these cases on every projected detail row.
	 * Text-only plans can select additional rows, so keep the full
	 * number computation for them and for the general reader. */
	uint64_t number;
	if (writer == X86_PLAIN || writer == X86_MEMORY_PAIR) {
		number = 0;
	} else if (writer == X86_DIRECT && output == X86_DETAIL) {
		const uint64_t byte = parts->word >> X86_WORD_IMMEDIATE & 255;
		const uint64_t value =
			WORD_CHOICE(control & X86_CONTROL_IMMEDIATE) ? byte : 0;
		number = WORD_CHOICE(control & X86_CONTROL_DISP) ?
				 (uint64_t)disp :
				 value;
	} else if (compact) {
		uint64_t raw;
		memcpy(&raw, code + parts->immediate_at, 8);
		const uint32_t left = X86_CONTROL_LEFT(control),
			       narrow = X86_CONTROL_NARROW(control);
		uint64_t value = (uint64_t)((int64_t)(raw << left) >> left);
		if (writer == X86_NO_SLOTS)
			value += WORD_CHOICE(control & X86_CONTROL_TARGET) ?
					 next :
					 0;
		value = value << narrow >> narrow;
		number = WORD_CHOICE(control & X86_CONTROL_IMMEDIATE) ? value :
									0;
	} else {
		number = X86_FUNCTION(number)(control, code, parts, disp, next);
	}

	if (output == X86_DETAIL && WORD_LIKELY(insn->detail != NULL))
		X86_FUNCTION(put_detail)
	(insn->detail, tables, row, code, parts, encoding, disp, number, next,
	 writer);
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->mnemonic + sizeof(row->mnemonic), 0,
	       sizeof(insn->mnemonic) - sizeof(row->mnemonic));
	if (writer == X86_MEMORY_PAIR) {
		/* memoryPair proves the piece kinds and index fields. Even
		 * 15+15+31+15+22+15 bytes leave room for a wide clear. */
		enum { fragment = sizeof(x86_word_wide) };
		const x86_word_piece *p = tables->word_pieces + row->more;
		const cs_word_text *texts = tables->word_texts;
		char *to = insn->op_str;
		const uint64_t word = parts->word;
		x86_clear_text_tail(insn);
		uint32_t slots[3];
		memcpy(slots, row->slot, sizeof(slots));
		to = word_put_text(to, texts,
				   p[0].value.base + x86_index(slots[0], word));
		to = word_put_text(to, texts,
				   p[1].value.base + x86_index(slots[1], word));
		to = x86_put_wide(to, tables->word_wides + p[2].value.base +
					      x86_index(slots[2], word));
		to = word_put_text(to, texts,
				   p[3].value.base +
					   (word >> X86_WORD_SCALE & 255));
		to = X86_FUNCTION(put_number)(to, (uint64_t)disp,
					      X86_STYLE_SUM | X86_STYLE_SIGNED,
					      X86_FUNCTION(is_absolute)(parts));
		to = word_put_text(to, texts, p[5].value.base);
		memset(to, 0, fragment);
	} else if (writer == X86_GENERAL && control & X86_CONTROL_SPECIAL) {
		X86_FUNCTION(put_pieces)
		(insn->op_str, tables, row, code, parts, disp, next);
	} else
		X86_FUNCTION(put_strings)
	(insn, tables, row, parts->word, number,
	 !compact && X86_FUNCTION(is_absolute)(parts), writer);
}

/* Everything the common path leaves to it. */
WORD_INLINE bool X86_FUNCTION(rare)(cs_insn *insn, const uint8_t *code,
				    size_t size, uint64_t address,
				    enum x86_output output)
{
	const struct X86_TABLES *tables = X86_FUNCTION(tables)();
	uint8_t padded[X86_READ_AHEAD];
	x86_word_parts parts;
	x86_word_encoding encoding;
	if (WORD_UNLIKELY(size < X86_READ_AHEAD)) {
		if (!size)
			return false;
		memset(padded, 0, sizeof(padded));
		memcpy(padded, code, size);
		code = padded;
	}
	if (X86_WIDE && code[0] == 0x62) {
#ifdef CS_X86_WORD_EVEX
		/* Both writers checked live options and hooks. An old detail
		 * buffer must not enable EVEX detail stores in text mode.
		 * Validate against the actual extent rather than the padding. */
		if ((output == X86_DETAIL ||
		     (output == X86_TEXT && !insn->detail)) &&
		    size >= 6 && X86_plainEvexMap(code)) {
			uint16_t length;
			if (code[5] >= 0xc0 ?
				    X86_writeAdmittedEvexRegisters(
					    code, size, insn, &length) :
				    X86_writeAdmittedEvexMemory(
					    code, size, insn, &length)) {
				insn->address = address;
				return true;
			}
		}
		/* Only a full input window can take the bare scan shortcut.
		 * A padded tail must not turn a truncated prefix into a hit. */
		if (output == X86_ID && size >= X86_READ_AHEAD) {
			const uint32_t record = X86_readWordEvexScan(code, size);
			if (!(record >> 8))
				return false;
			x86_put_header(insn, record >> 8, address,
				       (uint8_t)record, code);
			insn->mnemonic[0] = insn->op_str[0] = 0;
			return true;
		}
#endif
		return false;
	}
	if (code[0] == 0xc4 || code[0] == 0xc5) {
		if (!X86_FUNCTION(parse_vex)(tables, code, &parts, &encoding,
					     NULL, NULL, code[0] == 0xc4))
			return false;
	} else if (!X86_FUNCTION(parse_prefixed)(tables, code, &parts,
						 &encoding))
		return false;
	if (parts.length > size)
		return false;
	if (output == X86_ID) {
		const uint32_t id = (uint32_t)x86_find(tables->scan_root,
						       tables->scan_nodes,
						       tables->scan_entries,
						       parts.word, parts.root);
		if (!id)
			return false;
		x86_put_header(insn, id, address, parts.length, code);
		insn->mnemonic[0] = insn->op_str[0] = 0;
		return true;
	}
	const x86_word_row *row = X86_FUNCTION(checked_row)(tables, &parts);
	if (!row)
		return false;
	x86_put_header(insn, row->id, address, parts.length, code);
	X86_FUNCTION(emit)
	(insn, tables, code, &parts, &encoding, address, row, output,
	 X86_GENERAL);
	return true;
}

/* C5 implies map 1 and W=0. Use constant shifts on either side of
 * the C4 map check, which already needs to distinguish the two. */
WORD_INLINE uint32_t X86_FUNCTION(vex_scan)(uint32_t fields, uint32_t header,
					    bool three, uint32_t *id)
{
	const uint32_t opcode = fields >> 8 & 255;
	const uint32_t memory = (fields >> 16 & 255) < 0xc0;
	const uint32_t plan =
		x86_scan64.vex[header | opcode << 5 | memory << 4];
	const uint32_t tail = x86_scan32.address_length[fields >> 16 & 2047];
	/* vvvv is inverted on the wire. The plan tests all four bits for
	 * reserved forms, none for forms with a register operand. */
	const uint32_t invalid = plan & (~fields >> 3) & 15;
	*id = WORD_CHOICE(invalid) ? 0 : plan >> 4;
	/* Every admitted 0F38 and 0F3A form has ModR/M. Only 0F3A
	 * has an imm8. The generator checks this for every valid plan. */
	const uint32_t map = header >> 13;
	if (three && map)
		return 4 + tail + (map - 1);
	const uint32_t bits = x86_scan64.vex_shape[opcode];
	return 3 + three + (bits & 1) + ((bits >> 1) & tail);
}

#if X86_WIDE && defined(X86_SVE_SCAN)
/* Overlap both candidate length calculations with REX selection. All
 * sixteen REX banks and the unprefixed bank have 512 entries. Even the
 * unselected loads are in range. ID and validation use only one plan. */
WORD_INLINE uint32_t X86_FUNCTION(primary_parallel)(uint64_t bytes,
						    uint32_t *result)
{
	const uint32_t first = (uint32_t)bytes;
	const bool rex = (first & 0xf0) == 0x40;
	const unsigned bank = ((first & 15) + 1) * 512;
	const uint32_t *plans = x86_scan64.primary;
	const uint8_t *lengths = x86_scan32.address_length;
	const uint32_t a = plans[first & 255];
	const uint32_t b = plans[bank + (first >> 8 & 255)];
	const uint32_t tail_a = lengths[first >> 8 & 2047];
	const uint32_t tail_b = lengths[first >> 16 & 2047];
	uint32_t modrm, plan, length;
	bytes = WORD_CHOICE(rex) ? bytes >> 8 : bytes;
	if (WORD_UNLIKELY((bytes & 255) == 0x0f)) {
		plan = plans[(rex ? bank : 0) + 256 + (bytes >> 8 & 255)];
		modrm = (uint32_t)(bytes >> 16);
		length = rex + ((plan >> 3) & 15) +
			 (plan & lengths[modrm & 2047]);
	} else {
		plan = WORD_CHOICE(rex) ? b : a;
		length = WORD_CHOICE(rex) ? 1 + ((b >> 3) & 15) + (b & tail_b) :
					    ((a >> 3) & 15) + (a & tail_a);
		modrm = (uint32_t)(bytes >> 8);
	}
	*result = x86_scan64.ids[(plan >> 16) + ((plan >> 8) & modrm & 255)];
	return length;
}
#endif

/* The caller initializes *result to zero. Only a nonzero ID commits
 * the length; early prefix failures and rejected plans leave a miss. */
WORD_INLINE uint32_t X86_FUNCTION(scan)(const uint8_t *code, uint32_t *result,
					bool split_map)
{
	const uint8_t *lengths = x86_scan32.address_length;
	uint64_t bytes;
	memcpy(&bytes, code, sizeof(bytes));
	const uint32_t first = (uint32_t)bytes;
	uint32_t id, length;
	if (X86_WIDE && (first & 0xfe) == 0xc4) {
		if (first & 1) {
			length = X86_FUNCTION(vex_scan)((uint32_t)(bytes >> 8),
							first >> 8 & 7, false,
							&id);
		} else {
			const uint32_t map = first >> 8 & 31;
			if (WORD_UNLIKELY(map - 1 > 2))
				return 0;
			const uint32_t header = ((map - 1) << 13) |
						(first >> 20 & 8) |
						(first >> 16 & 7);
			length = X86_FUNCTION(vex_scan)((uint32_t)(bytes >> 16),
							header, true, &id);
		}
	} else if ((first & 255) == 0x66 || (first & 0xfe) == 0xf2) {
		const uint8_t lead = (uint8_t)first;
		const uint32_t group = lead == 0x66 ? 0 : 0xf4 - lead;
		const bool rex = X86_WIDE && (first & 0xf000) == 0x4000;
		const unsigned wide = rex && (first & 0x800);
		const uint64_t fields = bytes >> (rex ? 16 : 8);
		if (WORD_LIKELY((fields & 255) == 0x0f)) {
			const uint16_t *plans = X86_WIDE ?
							x86_scan64.secondary :
							x86_scan32.secondary;
			const uint32_t plan = plans[group * 512 + wide * 256 +
						    (fields >> 8 & 255)];
			id = plan >> 5;
			length = 3 + rex + (plan & 1) +
				 ((plan >> 1) & lengths[fields >> 16 & 2047]);
		} else {
			if (!X86_WIDE || lead != 0x66 || rex)
				return 0;
			/* The generated secondary IDs do not depend on segment
			 * bits. Accept one override on memory forms only. Limit
			 * prefixes to fit 0F, opcode, six address bytes and imm8
			 * in the architectural 15-byte instruction limit. */
			unsigned at = 1;
			while (at < 5 && code[at] == 0x66)
				++at;
			const uint32_t byte = code[at];
			const bool segment = (byte & 0xe7) == 0x26 ||
					     (byte & 0xfe) == 0x64;
			at += segment;
			if (code[at] != 0x0f)
				return 0;
			const uint32_t plan =
				x86_scan64.secondary[code[at + 1]];
			uint16_t addr;
			memcpy(&addr, code + at + 2, sizeof(addr));
			if (segment && (!(plan & 14) || (addr & 255) >= 0xc0))
				return 0;
			id = plan >> 5;
			length = 2 + at + (plan & 1) +
				 ((plan >> 1) & lengths[addr & 2047]);
		}
	} else {
#if X86_WIDE && defined(X86_SVE_SCAN)
		if (split_map)
			return X86_FUNCTION(primary_parallel)(bytes, result);
#endif
		const uint32_t *plans = X86_WIDE ? x86_scan64.primary :
						   x86_scan32.primary;
		const uint16_t *ids = X86_WIDE ? x86_scan64.ids :
						 x86_scan32.ids;
#if !X86_WIDE && defined(WORD_SSE2)
		/* Select the opcode and address window together. The plan
		 * and address length are independent loads; do not compute
		 * a candidate length to discard on a 0F escape. */
		uint32_t root = first & 255;
		uint32_t modrm = first >> 8;
		if (WORD_UNLIKELY(root == 0x0f)) {
			root = 256 + (first >> 8 & 255);
			modrm = first >> 16;
		}
		const uint32_t plan = plans[root];
		length = ((plan >> 3) & 15) + (plan & lengths[modrm & 2047]);
#elif !X86_WIDE
		/* The unprefixed plan and its address length depend only on
		 * the low word and SIB bits. Replace both on a 0F escape. */
		uint32_t plan = plans[first & 255];
		uint32_t modrm = first >> 8;
		length = ((plan >> 3) & 15) + (plan & lengths[modrm & 2047]);
		if (WORD_UNLIKELY((first & 255) == 0x0f)) {
			plan = plans[256 + (first >> 8 & 255)];
			modrm = first >> 16;
			length = ((plan >> 3) & 15) +
				 (plan & lengths[modrm & 2047]);
		}
#else
		const bool rex = (first & 0xf0) == 0x40;
		bytes = WORD_CHOICE(rex) ? bytes >> 8 : bytes;
		const bool escaped = (bytes & 255) == 0x0f;
#ifdef X86_MASKED
		/* REX 40..4F select banks 0..15 directly; bank 16 has
		 * no prefix. No increment on the opcode-to-length path. */
		const unsigned base =
			WORD_CHOICE(rex) ? (first & 15) * 512 : 16 * 512;
#else
		const unsigned base =
			WORD_CHOICE(rex) ? ((first & 15) + 1) * 512 : 0;
#endif
		/* An explicit escape test gives both loads constant shifts.
		 * Keep the branchless plan for hosts sensitive to mixed maps. */
		uint32_t plan, modrm;
		if (split_map) {
			if (WORD_UNLIKELY(escaped)) {
				plan = plans[base + 256 + (bytes >> 8 & 255)];
				modrm = (uint32_t)(bytes >> 16);
			} else {
				plan = plans[base + (bytes & 255)];
				modrm = (uint32_t)(bytes >> 8);
			}
		} else {
			const uint32_t root = WORD_CHOICE(escaped) ?
						      256 + (bytes >> 8 & 255) :
						      bytes & 255;
			plan = plans[base + root];
			modrm = (uint32_t)(bytes >> (escaped ? 16 : 8));
		}
		const uint32_t tail = lengths[modrm & 2047];
		length = ((plan >> 3) & 15) + (plan & tail);
#ifndef X86_MASKED
		length += rex;
#endif
#endif
		id = ids[(plan >> 16) + ((plan >> 8) & modrm & 255)];
	}
	*result = id;
	return length;
}

/* Select the output once per handle. A miss must keep the existing scan
 * and vector writers, not force the full MCInst/printer path. */
#define X86_DEFINE_DECODERS(name, output) \
	WORD_OUTLINE bool X86_FUNCTION( \
		rare##name)(csh ud, const uint8_t **code, size_t *size, \
			    uint64_t *address, cs_insn *insn) \
	{ \
		cs_struct *handle = (cs_struct *)(uintptr_t)ud; \
		if (!X86_FUNCTION(rare)(insn, *code, *size, *address, \
					output)) { \
			if (output != X86_ID) \
				return X86_disasmIterTextOrdinary( \
					ud, code, size, address, insn); \
			return X86_disasmIterOrdinary(ud, code, size, address, \
						      insn); \
		} \
		handle->errnum = CS_ERR_OK; \
		cs_disasm_iter_advance(code, size, address, insn->size); \
		return true; \
	} \
	X86_DEFINE_NEXT(name, output, name, false, false)

#define X86_DEFINE_NEXT(name, output, fallback, masked, split_map) \
	WORD_INLINE bool X86_FUNCTION( \
		next##name)(csh ud, const uint8_t **code, size_t *size, \
			    uint64_t *address, cs_insn *insn) \
	{ \
		const uint8_t *const at = *code; \
		const size_t left = *size; \
		const struct X86_TABLES *tables = X86_FUNCTION(tables)(); \
		cs_struct *handle = (cs_struct *)(uintptr_t)ud; \
		x86_word_parts parts; \
		x86_word_encoding encoding; \
		if (WORD_UNLIKELY( \
			    output == X86_ID ? \
				    handle->disasm != X86_getInstruction || \
					    handle->insn_id != \
						    X86_get_insn_id : \
				    X86_OUTPUT_UNSUPPORTED(handle, false))) \
			return X86_disasmIterOrdinary(ud, code, size, address, \
						      insn); \
		if (output == X86_ID) { \
			uint32_t id = 0; \
			const uint32_t length = \
				left >= X86_READ_AHEAD ? \
					X86_FUNCTION(scan)(at, &id, \
							   split_map) : \
					0; \
			if (WORD_UNLIKELY(!id)) \
				return X86_FUNCTION(rare##fallback)( \
					ud, code, size, address, insn); \
			const uint64_t where = *address; \
			x86_write_header(insn, id, where, length, at, masked); \
			insn->mnemonic[0] = insn->op_str[0] = 0; \
			handle->errnum = CS_ERR_OK; \
			*code = at + length; \
			*size = left - length; \
			*address = where + length; \
			return true; \
		} \
		const uint64_t where = *address; \
		if (WORD_LIKELY(left >= X86_READ_AHEAD)) { \
			uint16_t choice = 0; \
			const x86_word_row *row = X86_FUNCTION( \
				parse)(tables, at, &parts, &encoding, output, \
				       &choice); \
			if (X86_WIDE && !row && (at[0] & 0xfe) == 0xc4) { \
				/* Keep opcode and ModR/M offsets constant. */ \
				if (at[0] == 0xc4) { \
					X86_FUNCTION(parse_vex) \
					(tables, at, &parts, &encoding, &row, \
					 &choice, true); \
				} else { \
					X86_FUNCTION(parse_vex) \
					(tables, at, &parts, &encoding, &row, \
					 &choice, false); \
				} \
				if ((choice & \
				     (X86_ROW_NO_SLOTS | X86_ROW_SHORT)) == \
				    X86_VEX_MEMORY_PAIR) { \
					x86_put_header(insn, row->id, where, \
						       parts.length, at); \
					handle->errnum = CS_ERR_OK; \
					cs_disasm_iter_advance(code, size, \
							       address, \
							       parts.length); \
					X86_FUNCTION(emit) \
					(insn, tables, at, &parts, &encoding, \
					 where, row, output, X86_MEMORY_PAIR); \
					return true; \
				} \
			} \
			if (WORD_LIKELY(row)) { \
				x86_put_header(insn, row->id, where, \
					       parts.length, at); \
				/* From here the writer cannot decline. Publish the \
				 * next cursor without waiting for operand stores. */ \
				handle->errnum = CS_ERR_OK; \
				*code = at + parts.length; \
				*size = left - parts.length; \
				*address = where + parts.length; \
				if ((X86_WIDE || output == X86_DETAIL) && \
				    (choice & X86_ROW_SHORT)) { \
					if (choice & X86_ROW_NO_SLOTS) { \
						X86_FUNCTION(emit) \
						(insn, tables, at, &parts, \
						 &encoding, where, row, \
						 output, X86_NO_SLOTS); \
						return true; \
					} \
					if (!(row->control & \
					      X86_CONTROL_IMMEDIATE)) { \
						X86_FUNCTION(emit) \
						(insn, tables, at, &parts, \
						 &encoding, where, row, \
						 output, X86_PLAIN); \
						return true; \
					} \
					X86_FUNCTION(emit) \
					(insn, tables, at, &parts, &encoding, \
					 where, row, output, X86_SHORT); \
				} else { \
					parts.word |= \
						(uint64_t) \
							at[parts.immediate_at] \
						<< X86_WORD_IMMEDIATE; \
					X86_FUNCTION(emit) \
					(insn, tables, at, &parts, &encoding, \
					 where, row, output, X86_DIRECT); \
				} \
				return true; \
			} \
		} \
		return X86_FUNCTION(rare##fallback)(ud, code, size, address, \
						    insn); \
	}

X86_DEFINE_DECODERS(ID, X86_ID)
X86_DEFINE_DECODERS(Text, X86_TEXT)
X86_DEFINE_DECODERS(Detail, X86_DETAIL)

#ifdef X86_WORD_WIDE_DETAIL
/* Keep the same target when a prefixed instruction takes the outlined path. */
#pragma clang attribute push(__attribute__((target("avx2,bmi2"))), apply_to = function)
X86_DEFINE_DECODERS(Wide, X86_DETAIL)
#pragma clang attribute pop
#endif
#ifdef X86_MASKED
X86_MASKED X86_DEFINE_NEXT(Masked, X86_ID, ID, true, false)
#if X86_WIDE
X86_MASKED X86_DEFINE_NEXT(SplitMap, X86_ID, ID, true, true)
#endif
/* Split the 64-bit opcode maps without requiring masked byte stores. */
__attribute__((target("avx2,bmi2")))
X86_DEFINE_NEXT(Vector, X86_ID, ID, false, X86_WIDE)
#endif
#if X86_WIDE && defined(X86_SVE_SCAN)
X86_SVE_SCAN X86_DEFINE_NEXT(Predicated, X86_ID, ID, true, false)
#ifdef HWCAP_CPUID
X86_SVE_SCAN X86_DEFINE_NEXT(Parallel, X86_ID, ID, true, true)
#endif
#endif
#undef X86_DEFINE_NEXT
#undef X86_DEFINE_DECODERS

static x86_word_iter X86_FUNCTION(select)(const cs_struct *handle)
{
	if (handle->no_text) {
#ifdef X86_MASKED
		if (__builtin_cpu_supports("avx512bw") &&
		    __builtin_cpu_supports("avx512vl") &&
		    __builtin_cpu_supports("bmi2")) {
#if X86_WIDE
			if (__builtin_cpu_is("intel"))
				return X86_FUNCTION(nextSplitMap);
#endif
			return X86_FUNCTION(nextMasked);
		}
		if (__builtin_cpu_supports("avx2") &&
		    __builtin_cpu_supports("bmi2"))
			return X86_FUNCTION(nextVector);
#endif
#if X86_WIDE && defined(X86_SVE_SCAN)
		const unsigned long caps = getauxval(AT_HWCAP);
		if (caps & HWCAP_SVE) {
#ifdef HWCAP_CPUID
			/* This is only a scheduling hint: both paths require
			 * exactly the same ISA if the thread migrates. */
			if (caps & HWCAP_CPUID) {
				uint64_t midr;
				__asm__("mrs %0, midr_el1" : "=r"(midr));
				/* Arm Neoverse V3 (implementer 0x41, part 0xd84). */
				if ((midr >> 24 & 255) == 0x41 &&
				    (midr >> 4 & 0xfff) == 0xd84)
					return X86_FUNCTION(nextParallel);
			}
#endif
			return X86_FUNCTION(nextPredicated);
		}
#endif
		return X86_FUNCTION(nextID);
	}
#ifdef X86_WORD_WIDE_DETAIL
	if (handle->detail_opt && __builtin_cpu_supports("avx2") &&
	    __builtin_cpu_supports("bmi2"))
		return X86_FUNCTION(nextWide);
#endif
	return handle->detail_opt ? X86_FUNCTION(nextDetail) :
				    X86_FUNCTION(nextText);
}
