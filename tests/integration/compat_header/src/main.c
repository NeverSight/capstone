// SPDX-FileCopyrightText: 2024 Rot127 <unisono@quyllur.org>
// SPDX-License-Identifier: BSD-3.0-Clause

#include "compat.h"
#include <capstone/capstone.h>
#include <stdio.h>

int main()
{
	if (cs_support(CS_ARCH_AARCH64) && arm64() != 0) {
		printf("Failed the arm64 compatibility header test.\n");
		return -1;
	}
	if (cs_support(CS_ARCH_SYSTEMZ) && sysz() != 0) {
		printf("Failed the sysz compatibility header test.\n");
		return -1;
	}
	if (cs_support(CS_ARCH_RISCV) && riscv() != 0) {
		printf("Failed the riscv compatibility header test.\n");
		return -1;
	}
}
