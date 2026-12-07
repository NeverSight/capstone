/* Capstone Disassembly Engine */
/* By Rot127 <unisono@quyllur.org>, 2023 */

#include "MCInstPrinter.h"
#include "cs_priv.h"
#include <capstone/platform.h>

#include "MCInstAliasCondition.h"

/// Check if PatternsForOpcode is all zero.
static inline bool validOpToPatter(const PatternsForOpcode *P)
{
	return !(P->Opcode == 0 && P->PatternStart == 0 && P->NumPatterns == 0);
}

const char *matchAliasPatterns(MCInst *MI, const AliasMatchingData *M)
{
	// Generated tables are sorted, immutable, and end in an all-zero sentinel.
	// Cache only the prefix needed by previous lookups so a new handle does
	// not scan the entire table when decoding a short instruction sequence.
	cs_struct *handle = MI->csh;
	size_t count = 0;
	if (handle && handle->alias_opcode_table == M->OpToPatterns)
		count = handle->alias_opcode_count;
	unsigned MIOpcode = MI->Opcode;
	size_t i = 0;
#if defined(CAPSTONE_RISCV_ONLY) && !defined(CAPSTONE_DIET)
	/* The generated RISC-V index passes a suffix starting at the
	 * selected opcode. Zero can also be the sentinel. */
	if (MIOpcode && M->OpToPatterns[0].Opcode == MIOpcode)
		count = 1;
	else
#endif
	if (!count || M->OpToPatterns[count - 1].Opcode < MIOpcode) {
		i = count;
		while (validOpToPatter(&M->OpToPatterns[i]) &&
		       M->OpToPatterns[i].Opcode < MIOpcode)
			++i;
		count = i + validOpToPatter(&M->OpToPatterns[i]);
		if (handle) {
			handle->alias_opcode_table = M->OpToPatterns;
			handle->alias_opcode_count = count;
		}
	} else {
		size_t end = count;
		while (i < end) {
			size_t middle = i + (end - i) / 2;
			if (M->OpToPatterns[middle].Opcode < MIOpcode)
				i = middle + 1;
			else
				end = middle;
		}
	}
	if (i == count || M->OpToPatterns[i].Opcode != MIOpcode)
		return NULL;

#define CS_ALIAS_SELECTED_ROW M->OpToPatterns[i]
#include "MCInstAliasMatch.inc"
#undef CS_ALIAS_SELECTED_ROW
}

// TODO Add functionality to toggle the flag.
bool getUseMarkup(void)
{
	return false;
}

/// Utility functions to make adding mark ups simpler.
const char *markup(const char *s)
{
	static const char *no_markup = "";
	if (getUseMarkup())
		return s;
	else
		return no_markup;
}

// binary search for encoding in IndexType array
// return -1 if not found, or index if found
unsigned int binsearch_IndexTypeEncoding(const struct IndexType *index,
					 size_t size, uint16_t encoding)
{
	// binary searching since the index is sorted in encoding order
	size_t left, right, m;

	right = size - 1;

	if (encoding < index[0].encoding || encoding > index[right].encoding)
		// not found
		return -1;

	left = 0;

	while (left <= right) {
		m = (left + right) / 2;
		if (encoding == index[m].encoding) {
			// LLVM actually uses lower_bound for the index table search
			// Here we need to check if a previous entry is of the same encoding
			// and return the first one.
			while (m > 0 && encoding == index[m - 1].encoding)
				--m;
			return m;
		}

		if (encoding < index[m].encoding)
			right = m - 1;
		else
			left = m + 1;
	}

	// not found
	return -1;
}

// binary search for encoding in IndexTypeStr array
// return -1 if not found, or index if found
unsigned int binsearch_IndexTypeStrEncoding(const struct IndexTypeStr *index,
					    size_t size, const char *name)
{
	// binary searching since the index is sorted in encoding order
	size_t left, right, m;

	right = size - 1;

	int str_left_cmp = strcmp(name, index[0].name);
	int str_right_cmp = strcmp(name, index[right].name);
	if (str_left_cmp < 0 || str_right_cmp > 0)
		// not found
		return -1;

	left = 0;

	while (left <= right) {
		m = (left + right) / 2;
		if (strcmp(name, index[m].name) == 0) {
			// LLVM actually uses lower_bound for the index table search
			// Here we need to check if a previous entry is of the same encoding
			// and return the first one.
			while (m > 0 && (strcmp(name, index[m - 1].name) == 0))
				--m;
			return m;
		}

		if (strcmp(name, index[m].name) < 0)
			right = m - 1;
		else
			left = m + 1;
	}

	// not found
	return -1;
}
