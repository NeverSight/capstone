/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include "SStream.h"
#include "cs_priv.h"
#include "utils.h"

#ifdef AARCH64_COMBINED_UIMM
#if defined(__ELF__)
__attribute__((section(".cs_aarch64_prefixed_u32")))
#endif
void SStream_concatUImm32(SStream *ss, uint32_t val)
{
	assert(ss);
	SSTREAM_RETURN_IF_CLOSED(ss);
#if !defined(CAPSTONE_DIET) && defined(CAPSTONE_USE_SYS_DYN_MEM) && \
	!defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE) && \
	!defined(_WIN32_WCE) && HEX_THRESHOLD == 9
	/* Without operand markup the prefix and magnitude form one string. */
	if (cs_vsnprintf == cs_default_vsnprintf &&
	    !(ss->markup_stream && ss->prefixed_by_markup) &&
	    ss->index <= sizeof(ss->buffer) - sizeof("#0xffffffff")) {
		char number[sizeof("#0xffffffff")];
		char *end = number + sizeof(number) - 1;
		*end = '\0';
		char *out = end;
		if (val <= HEX_THRESHOLD) {
			*--out = (char)('0' + val);
		} else {
			do {
				*--out = "0123456789abcdef"[val & 15];
				val >>= 4;
			} while (val);
			*--out = 'x';
			*--out = '0';
		}
		*--out = '#';
		SStream_concat0_n(ss, out, (size_t)(end - out));
		return;
	}
#endif
	printUInt32Bang(ss, val);
}
#endif
