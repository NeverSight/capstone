/* Packed canonical output rows for PE32 SIMD addresses. */
#ifdef X86_ATT_MEMORY_PLANS
static const uint32_t att_memory_plan[] X86_ATT_MEMORY_PLANS = {
	0,
	UINT32_C(0x821a967),
	UINT32_C(0x8218b62),
	UINT32_C(0x3c643d65),
	UINT32_C(0x881d457),
	UINT32_C(0x881d55c),
	UINT32_C(0x884095a),
	UINT32_C(0x884045f),
	UINT32_C(0x821d458),
	UINT32_C(0x821d55d),
	UINT32_C(0x824095b),
	UINT32_C(0x8240460),
	UINT32_C(0x821ab6b),
	UINT32_C(0x821855e),
	UINT32_C(0x3c643769),
	UINT32_C(0x821a066),
	UINT32_C(0x1c64cd59),
	UINT32_C(0x821a864),
	UINT32_C(0x3c650a63),
};
#endif

/* Both VEX.L values use the VMOVDQA access and operand-order plan.
 * The writer takes the operand widths from VEX.L. */
static const uint32_t att_memory_index[] X86_ATT_READ_DATA = {
	UINT32_C(0x1d5),
	UINT32_C(0x42001fd),
	UINT32_C(0xdc7117f),
	UINT32_C(0x1dc7116f),
	UINT32_C(0x2c0001eb),
	UINT32_C(0x302001fe),
	UINT32_C(0x382001f5),
	UINT32_C(0x402001e5),
};
