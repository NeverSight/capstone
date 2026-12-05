/* Capstone Disassembly Engine */
/* By Nguyen Anh Quynh <aquynh@gmail.com>, 2013-2019 */

#ifndef CS_X86_INSTPRINTERCOMMON_H
#define CS_X86_INSTPRINTERCOMMON_H

#include "../../MCInst.h"
#include "../../SStream.h"

#define CS_X86_MAXIMUM_OPERAND_SIZE 6

#ifdef X86_ATT_REGISTER_OUTPUT
CAPSTONE_INTERNAL void X86_ATT_appendRegister(SStream *stream,
					      const char *format,
					      const char *name);
/* Preserve SStream_concat's variadic call sequence on x86-64. AArch64
 * passes the address directly without setting up a variadic argument list. */
#ifdef __x86_64__
CAPSTONE_INTERNAL void X86_ATT_appendAddress(SStream *stream, const char *format,
					     ...);
CAPSTONE_INTERNAL void X86_ATT_appendU8(SStream *stream, const char *format, unsigned value);
#else
CAPSTONE_INTERNAL void X86_ATT_appendAddress(SStream *stream, const char *format,
					     uint64_t value);
#define X86_ATT_appendU8 SStream_concat
#endif
#else
#define X86_ATT_appendRegister SStream_concat
#define X86_ATT_appendU8 SStream_concat
#define X86_ATT_appendAddress SStream_concat
#endif

static inline uint64_t X86_relativeBranchTarget(cs_mode mode, uint64_t address,
						uint16_t length,
						uint64_t displacement,
						uint8_t immediate_size)
{
	uint64_t target = displacement + length + address;
	if (!(mode & CS_MODE_64))
		target &= UINT64_C(0xffffffff);
	else if ((mode & CS_MODE_X86_AMD) && immediate_size == 2)
		target &= UINT64_C(0xffff);
	return target;
}

void X86_printMemoryScale(SStream *O, uint64_t scale, bool att);

void printSSEAVXCC(MCInst *MI, unsigned Op, SStream *O);
void printXOPCC(MCInst *MI, unsigned Op, SStream *O);
void printRoundingControl(MCInst *MI, unsigned Op, SStream *O);

#endif
