MYCFLAGS = -D_GNU_SOURCE -O3 -Wno-deprecated-declarations
MYLDLIBS = -lcrypto -lpthread

BINS = mfulc_des_brute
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

mfulc_des_brute : $(OBJDIR)/mfulc_des_brute.o $(MYOBJS)
