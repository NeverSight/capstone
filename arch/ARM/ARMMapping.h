/* Capstone Disassembly Engine */
/* By Nguyen Anh Quynh <aquynh@gmail.com>, 2013-2019 */

#ifndef CS_ARM_MAPPING_H
#define CS_ARM_MAPPING_H

#include "../../include/capstone/capstone.h"
#include "../../utils.h"
#include "../../Mapping.h"
#include "../../MCInstPrinter.h"
#include "ARMBaseInfo.h"

typedef enum {
#include "ARMGenCSOpGroup.inc"
} arm_op_group;

extern const ARMBankedReg_BankedReg *
ARMBankedReg_lookupBankedRegByEncoding(uint8_t Encoding);
extern const ARMSysReg_MClassSysReg *
ARMSysReg_lookupMClassSysRegByEncoding(uint16_t Encoding);

// return name of register in friendly string
const char *ARM_reg_name(csh handle, unsigned int reg);

/* Formatted single-character literals preserve the original %s call for
 * applications that install a formatter through CS_OPT_MEM. */
#if !defined(CAPSTONE_DIET) && defined(CAPSTONE_USE_SYS_DYN_MEM) && \
	!defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE) && \
	!defined(_WIN32_WCE) && defined(__clang__) && \
	(defined(CAPSTONE_ARM_NATIVE_FORMAT) || \
	 (defined(__linux__) && defined(CAPSTONE_ARM_ONLY) && \
	  (defined(__x86_64__) || defined(__aarch64__))))
static inline void ARM_printFormattedChar(SStream *O, const char *literal)
{
	if (cs_vsnprintf == cs_default_vsnprintf) {
		SStream_concat1(O, literal[0]);
		return;
	}
	SStream_concat(O, "%s", literal);
}
#elif defined(CAPSTONE_ARM_FORMAT_PUNCTUATION_X64) && !defined(CAPSTONE_DIET) && \
	defined(CAPSTONE_USE_SYS_DYN_MEM) && !defined(CAPSTONE_HAS_OSXKERNEL) && \
	!defined(_KERNEL_MODE) && !defined(_WIN32_WCE) && defined(__linux__) && \
	defined(__clang__) && defined(__x86_64__)
#define ARM_FORMATTED_CHAR_CALL
CAPSTONE_INTERNAL void ARM_formatChar(SStream *O, const char *fmt, ...);
#define ARM_printFormattedChar(O, literal) ARM_formatChar((O), "%s", (const char *)(literal))
#else
#define ARM_printFormattedChar(O, literal) SStream_concat((O), "%s", (literal))
#endif

#ifdef ARM_FORMATTED_CHAR_CALL
CAPSTONE_INTERNAL void ARM_formatImm12Prefix(SStream *O, const char *fmt,
					     const char *separator, const char *tag, ...);
#else
#define ARM_formatImm12Prefix SStream_concat
#endif

#if (defined(CAPSTONE_ARM_IMM12_SUFFIX) || defined(CAPSTONE_ARM_IMM12_NUMBER)) && \
	defined(CAPSTONE_USE_SYS_DYN_MEM) && !defined(CAPSTONE_DIET) && \
	!defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE) && \
	!defined(_WIN32_WCE) && HEX_THRESHOLD == 9
/* The caller has reserved five bytes for the digits of an unsigned imm12. */
static inline char *ARM_writeImm12Digits(char *out, int32_t value)
{
	static const char digits[] = "0123456789abcdef";
	if (value <= HEX_THRESHOLD) {
		*out++ = (char)('0' + value);
	} else {
		*out++ = '0';
		*out++ = 'x';
		if (value >= 0x100)
			*out++ = digits[value >> 8];
		if (value >= 0x10)
			*out++ = digits[(value >> 4) & 15];
		*out++ = digits[value & 15];
	}
	return out;
}
#define ARM_HAS_IMM12_DIGITS
#endif

#if defined(CAPSTONE_ARM_IMM12_SUFFIX) && defined(ARM_HAS_IMM12_DIGITS)
static inline bool ARM_printPositiveImm12End(SStream *O, int32_t offset)
{
	if (offset <= 0 || offset > 0xfff || O->is_closed || O->markup_stream ||
	    O->index > sizeof(O->buffer) - sizeof(", #0xfff]") ||
	    cs_vsnprintf != cs_default_vsnprintf || getUseMarkup())
		return false;

	char *out = O->buffer + O->index;
	memcpy(out, ", #", 3);
	out = ARM_writeImm12Digits(out + 3, offset);
	*out++ = ']';
	*out = '\0';
	O->index = (size_t)(out - O->buffer);
	return true;
}
#else
#define ARM_printPositiveImm12End(O, offset) false
#endif

#if defined(CAPSTONE_ARM_IMM12_NUMBER) && defined(ARM_FORMATTED_CHAR_CALL) && \
	defined(ARM_HAS_IMM12_DIGITS)
#define ARM_FORMATTED_IMM12_CALL
CAPSTONE_INTERNAL void ARM_printImm12OffsetNumber(SStream *O, int32_t offset);
#else
#define ARM_printImm12OffsetNumber printInt32Bang
#endif

/* A disabled markup tag contributes no text. A callback can observe
 * even an empty argument, and a markup stream can close a pending tag. */
#if defined(CAPSTONE_ARM_AARCH64_MIPS_X86) && defined(__linux__) && \
	defined(__x86_64__) && defined(__GNUC__) && !defined(__clang__)
#define CAPSTONE_ARM_FORMAT_MARKUP
#endif
#if defined(CAPSTONE_ARM_FORMAT_MARKUP) && !defined(CAPSTONE_DIET) && \
	defined(CAPSTONE_USE_SYS_DYN_MEM) && !defined(CAPSTONE_HAS_OSXKERNEL) && \
	!defined(_KERNEL_MODE) && !defined(_WIN32_WCE)
static inline void ARM_printMarkup(SStream *O, const char *tag)
{
	const char *text = markup(tag);
	if (!text[0] && cs_vsnprintf == cs_default_vsnprintf &&
	    !O->is_closed && !O->markup_stream && O->index < SSTREAM_BUF_LEN - 1) {
		O->buffer[O->index] = '\0';
		return;
	}
	SStream_concat(O, "%s", text);
}
#else
#define ARM_printMarkup(stream, tag) SStream_concat((stream), "%s", markup(tag))
#endif

void ARM_printer(MCInst *MI, SStream *O, void * /* MCRegisterInfo* */ info);

// given internal insn id, return public instruction ID
void ARM_get_insn_id(cs_struct *h, cs_insn *insn, unsigned int id);

const char *ARM_insn_name(csh handle, unsigned int id);

const char *ARM_group_name(csh handle, unsigned int id);

// check if this insn is relative branch
bool ARM_rel_branch(cs_struct *h, unsigned int insn_id);

bool ARM_blx_to_arm_mode(cs_struct *h, unsigned int insn_id);

void ARM_reg_access(const cs_insn *insn, cs_regs regs_read,
		    uint8_t *regs_read_count, cs_regs regs_write,
		    uint8_t *regs_write_count);

const ARMBankedReg_BankedReg *
ARMBankedReg_lookupBankedRegByEncoding(uint8_t encoding);

bool ARM_getInstruction(csh handle, const uint8_t *code, size_t code_len,
			MCInst *instr, uint16_t *size, uint64_t address,
			void *info);
void ARM_set_instr_map_data(MCInst *MI);
#ifdef ARM_MIXED_A32_SCAN
CAPSTONE_INTERNAL void ARM_restoreA32Decoder(cs_struct *handle);
CAPSTONE_INTERNAL void ARM_selectA32ScanDecoder(cs_struct *handle);
#endif

void ARM_init_mri(MCRegisterInfo *MRI);

// cs_detail related functions
void ARM_init_cs_detail(MCInst *MI);
/* Ordinary predicates already have their condition in the printer. The
 * mandatory variants use the same rules with different special cases. */
static inline void ARM_set_predicate_detail(MCInst *MI, arm_op_group group,
					    ARMCC_CondCodes cc)
{
	if (cc == ARMCC_UNDEF && group == ARM_OP_GROUP_PredicateOperand) {
		ARM_get_detail(MI)->cc = ARMCC_UNDEF;
		return;
	}
	ARM_get_detail(MI)->cc = cc;
	if (cc == ARMCC_HS &&
	    group == ARM_OP_GROUP_MandatoryRestrictedPredicateOperand)
		return;
	if (cc != ARMCC_AL)
		map_add_implicit_read(MI, ARM_REG_CPSR);
}

void ARM_add_cs_detail_0(MCInst *MI, int /* arm_op_group */ op_group,
			 size_t op_num);
void ARM_add_cs_detail_1(MCInst *MI, int /* arm_op_group */ op_group,
			 size_t op_num, uint64_t templ_arg_0);
void ARM_add_cs_detail_2(MCInst *MI, int /* arm_op_group */ op_group,
			 size_t op_num, uint64_t templ_arg_0,
			 uint64_t templ_arg_1);

void ARM_insert_detail_op_reg_at(MCInst *MI, unsigned index, arm_reg Reg,
				 cs_ac_type access);
void ARM_insert_detail_op_imm_at(MCInst *MI, unsigned index, int64_t Val,
				 cs_ac_type access);
void ARM_set_detail_op_reg(MCInst *MI, unsigned OpNum, arm_reg Reg);
void ARM_set_detail_op_sysop(MCInst *MI, int SysReg, arm_op_type type,
			     bool IsOutReg, uint8_t Mask, uint16_t Sysm);
void ARM_set_detail_op_imm(MCInst *MI, unsigned OpNum, arm_op_type ImmType,
			   int64_t Imm);
void ARM_set_detail_op_float(MCInst *MI, unsigned OpNum, uint64_t Imm);
void ARM_set_detail_op_mem(MCInst *MI, unsigned OpNum, bool is_index_reg,
			   int scale, uint64_t Val);
void ARM_set_detail_op_mem_offset(MCInst *MI, unsigned OpNum, uint64_t Val,
				  bool subtracted);
void ARM_set_detail_op_neon_lane(MCInst *MI, unsigned OpNum);

void ARM_check_updates_flags(MCInst *MI);

/* The enclosing detail or the individual operand has already been cleared. */
static inline void ARM_setInvalidLaneIndices(cs_arm_op *op)
{
	op->vector_index = -1;
	op->neon_lane = -1;
}

void ARM_setup_op(cs_arm_op *op);
void ARM_add_vector_data(MCInst *MI, arm_vectordata_type data_type);
void ARM_add_vector_size(MCInst *MI, unsigned size);

#endif // CS_ARM_MAPPING_H
