/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_PPC_FEATURE_BITS_H
#define CS_PPC_FEATURE_BITS_H

#include <limits.h>
#include "../../utils.h"
#include "PPCMCTargetDesc.h"

static int P7InheritableFeatures[] = {
	PPC_DirectivePwr7,     PPC_FeatureAltivec,
	PPC_FeatureVSX,	       PPC_FeatureMFOCRF,
	PPC_FeatureFCPSGN,     PPC_FeatureFSqrt,
	PPC_FeatureFRE,	       PPC_FeatureFRES,
	PPC_FeatureFRSQRTE,    PPC_FeatureFRSQRTES,
	PPC_FeatureRecipPrec,  PPC_FeatureSTFIWX,
	PPC_FeatureLFIWAX,     PPC_FeatureFPRND,
	PPC_FeatureFPCVT,      PPC_FeatureISEL,
	PPC_FeaturePOPCNTD,    PPC_FeatureCMPB,
	PPC_FeatureLDBRX,      PPC_Feature64Bit,
	PPC_FeatureBPERMD,     PPC_FeatureExtDiv,
	PPC_FeatureMFTB,       PPC_DeprecatedDST,
	PPC_FeatureTwoConstNR, PPC_FeatureUnalignedFloats,
	PPC_FeatureISA2_06,    INT_MAX
};

static int *P7Features[] = { P7InheritableFeatures };

// Power8
static int P8AdditionalFeatures[] = { PPC_DirectivePwr8,
				      PPC_FeatureP8Altivec,
				      PPC_FeatureP8Vector,
				      PPC_FeatureP8Crypto,
				      PPC_FeatureHTM,
				      PPC_FeatureDirectMove,
				      PPC_FeatureICBT,
				      PPC_FeaturePartwordAtomic,
				      PPC_FeatureQuadwordAtomic,
				      PPC_FeaturePredictableSelectIsExpensive,
				      PPC_FeatureISA2_07,
				      PPC_FeatureCRBits,
				      INT_MAX };

static int P8SpecificFeatures[] = { PPC_FeatureAddiLoadFusion,
				    PPC_FeatureAddisLoadFusion, INT_MAX };

static int *P8Features[] = { P7InheritableFeatures, P8AdditionalFeatures,
			     P8SpecificFeatures };

static int P9AdditionalFeatures[] = { PPC_DirectivePwr9,
				      PPC_FeatureP9Altivec,
				      PPC_FeatureP9Vector,
				      PPC_FeaturePPCPreRASched,
				      PPC_FeaturePPCPostRASched,
				      PPC_FeatureISA3_0,
				      PPC_FeaturePredictableSelectIsExpensive,
				      INT_MAX };

static int P9SpecificFeatures[] = { PPC_FeatureVectorsUseTwoUnits, INT_MAX };

static int *P9Features[] = { P7InheritableFeatures, P8AdditionalFeatures,
			     P9AdditionalFeatures, P9SpecificFeatures };

static int P10AdditionalFeatures[] = { PPC_FeatureStoreFusion,
				       PPC_FeatureAddLogicalFusion,
				       PPC_FeatureLogicalAddFusion,
				       PPC_FeatureLogicalFusion,
				       PPC_FeatureArithAddFusion,
				       PPC_FeatureSha3Fusion,
				       PPC_DirectivePwr10,
				       PPC_FeatureISA3_1,
				       PPC_FeaturePrefixInstrs,
				       PPC_FeaturePCRelativeMemops,
				       PPC_FeatureP10Vector,
				       PPC_FeatureMMA,
				       PPC_FeaturePairedVectorMemops,
				       PPC_FeatureFastMFLR,
				       INT_MAX };

static int *P10Features[] = { P7InheritableFeatures, P8AdditionalFeatures,
			      P9AdditionalFeatures, P10AdditionalFeatures };

static int FutureAdditionalFeatures[] = { PPC_FeatureISAFuture, INT_MAX };

static int *FutureFeatures[] = { P7InheritableFeatures, P8AdditionalFeatures,
				 P9AdditionalFeatures, P10AdditionalFeatures,
				 FutureAdditionalFeatures };

static inline bool is_feature_of(int feature, int **feature_set, int set_size)
{
	for (size_t i = 0; i < set_size; ++i) {
		size_t j = 0;
		while (feature_set[i][j] != INT_MAX) {
			if (feature == feature_set[i][j]) {
				return true;
			}
			++j;
		}
	}
	return false;
}

static inline bool PPC_featureInMode(unsigned int mode, unsigned int feature)
{
	if (feature == PPC_FeatureQPX) {
		return (mode & CS_MODE_QPX) != 0;
	} else if (feature == PPC_FeatureSPE) {
		return (mode & CS_MODE_SPE) != 0;
	} else if (feature == PPC_FeatureBookE) {
		return (mode & CS_MODE_BOOKE) != 0;
	} else if (feature == PPC_FeaturePS) {
		return (mode & CS_MODE_PS) != 0;
	} else if (feature == PPC_FeatureModernAIXAs) {
		return (mode & CS_MODE_MODERN_AIX_AS) != 0;
	} else if (feature == PPC_AIXOS) {
		return (mode & CS_MODE_AIX_OS) != 0 ||
		       (mode & CS_MODE_MODERN_AIX_AS) != 0;
	} else if (feature == PPC_FeatureMSYNC) {
		return (mode & CS_MODE_MSYNC) != 0;
	}
	if ((mode & (CS_MODE_PWR7 | CS_MODE_PWR8 | CS_MODE_PWR9 |
		     CS_MODE_PWR10 | CS_MODE_PPC_ISA_FUTURE)) == 0) {
		// By default support everything
		return true;
	}

	if (is_feature_of(feature, P7Features, ARR_SIZE(P7Features))) {
		return (mode & (CS_MODE_PWR7 | CS_MODE_PWR8 | CS_MODE_PWR9 |
				CS_MODE_PWR10 | CS_MODE_PPC_ISA_FUTURE));
	}
	if (is_feature_of(feature, P8Features, ARR_SIZE(P8Features))) {
		return (mode & (CS_MODE_PWR8 | CS_MODE_PWR9 | CS_MODE_PWR10 |
				CS_MODE_PPC_ISA_FUTURE));
	}
	if (is_feature_of(feature, P9Features, ARR_SIZE(P9Features))) {
		return (mode & (CS_MODE_PWR9 | CS_MODE_PWR10 |
				CS_MODE_PPC_ISA_FUTURE));
	}
	if (is_feature_of(feature, P10Features, ARR_SIZE(P10Features))) {
		return (mode & (CS_MODE_PWR10 | CS_MODE_PPC_ISA_FUTURE));
	}
	if (is_feature_of(feature, FutureFeatures, ARR_SIZE(FutureFeatures))) {
		return (mode & CS_MODE_PPC_ISA_FUTURE);
	}

	// By default support everything
	return true;
}

#endif
