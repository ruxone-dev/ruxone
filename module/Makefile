# SPDX-License-Identifier: GPL-2.0-or-later
# Out-of-tree build against the running kernel (see docs/architecture.md):
#   make [KDIR=/lib/modules/<release>/build] [RUSTC=<the tree's rustc>] [W=1]
KDIR ?= /lib/modules/$(shell uname -r)/build

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean

.PHONY: all clean
