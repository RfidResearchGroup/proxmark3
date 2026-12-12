#-----------------------------------------------------------------------------
# Copyright (C) Proxmark3 contributors. See AUTHORS.md for details.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# See LICENSE.txt for the text of the license.
#-----------------------------------------------------------------------------
# Firmware sources built for the host, with the firmware's defines
MYSRCPATHS = ../../armsrc ../../common ../../common/crapto1 ../../common/mbedtls
MYSRCS = cmac_calc.c optimized_cipher.c sha1_process.c \
         iclass_elite.c iclass_ikeys.c bitstream.c commonutil.c crc16.c crypto1.c \
         aes.c des.c sha1.c sha256.c platform_util.c
# -iquote: armsrc/string.h must not replace the libc one in <string.h>
MYINCLUDES = -I../../include -I../../common -I../../common/mbedtls -iquote ../../armsrc
MYDEFS = -DON_DEVICE -DRAMFUNC= -DMBEDTLS_SHA1_PROCESS_ALT -DMBEDTLS_SHA256_SMALLER
MYCFLAGS =

BINS = fwtest
# a test, not installed
INSTALLTOOLS =

include ../../Makefile.host

fwtest : $(OBJDIR)/fwtest.o $(MYOBJS)
