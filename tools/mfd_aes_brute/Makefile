MYSRCPATHS = ../../common ../../common/mbedtls
MYSRCS = util_posix.c randoms.c
MYINCLUDES =  -I../../include -I../../common -I../../common/mbedtls
MYCFLAGS = -O3 -ffast-math
MYDEFS =
MYLDLIBS = -lcrypto

SUPPORT_MARCH ?= $(shell $(CC) -xc /dev/null -c -o /dev/null -march=native > /dev/null 2>/dev/null && echo y)
SUPPORT_MCPU ?= $(shell $(CC) -xc /dev/null -c -o /dev/null -mcpu=native > /dev/null 2>/dev/null && echo y)
# Termux / Android safety
ifneq ($(TERMUX_VERSION),)
  SUPPORT_MARCH := n
  SUPPORT_MCPU  := n
endif

ifeq ($(DONT_BUILD_NATIVE),y)
    # do nothing
else ifeq ($(SUPPORT_MARCH),y)
    MYCFLAGS += -march=native
else ifeq ($(SUPPORT_MCPU),y)
    MYCFLAGS += -mcpu=native
endif

ifneq ($(SKIPPTHREAD),1)
    MYLDLIBS += -lpthread
endif

BINS = brute_key mfd_aes_brute mfd_multi_brute
INSTALLTOOLS = $(BINS)

include ../../Makefile.host

# checking platform can be done only after Makefile.host
ifneq (,$(findstring MINGW,$(platform)))
    # Mingw uses by default Microsoft printf, we want the GNU printf (e.g. for %z)
    # and setting _ISOC99_SOURCE sets internally __USE_MINGW_ANSI_STDIO=1
    MYCFLAGS += -D_ISOC99_SOURCE
endif

# OS X needs linking to openssl
# pkg-config first (e.g. MacPorts' openssl3 lives in libexec), then per package manager
ifeq ($(shell pkg-config --exists libcrypto 2>/dev/null && echo y),y)
    MYCFLAGS += $(shell pkg-config --cflags libcrypto)
    MYLDFLAGS += $(shell pkg-config --libs-only-L libcrypto)
else ifeq ($(USE_BREW),1)
    # brew's openssl alias can point at an uninstalled major (e.g. openssl@4);
    # pick the newest keg that actually has the headers.
    OPENSSL_PREFIX := $(shell for f in openssl openssl@3 openssl@1.1; do \
        p=$$(brew --prefix $$f 2>/dev/null); \
        [ -f "$$p/include/openssl/evp.h" ] && { echo $$p; break; }; \
      done)
    MYCFLAGS += -I$(OPENSSL_PREFIX)/include
    MYLDFLAGS += -L$(OPENSSL_PREFIX)/lib
else ifeq ($(USE_MACPORTS),1)
    MYCFLAGS += -I$(MACPORTS_PREFIX)/include/openssl-3
    MYLDFLAGS += -L$(MACPORTS_PREFIX)/lib/openssl-3
endif

showinfo:
	@echo "C flags: $(MYCFLAGS)"

brute_key : $(OBJDIR)/brute_key.o $(MYOBJS)

mfd_aes_brute : $(OBJDIR)/mfd_aes_brute.o $(MYOBJS)

mfd_multi_brute : $(OBJDIR)/mfd_multi_brute.o $(MYOBJS)
