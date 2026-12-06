#! /bin/bash

#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#

mkdir -p ../src/main/jniLibs/arm64-v8a

CLANG_BIN="${ANDROID_CLANG:-clang}"
"${CLANG_BIN}" -O2 -ffreestanding -fno-stack-protector -nostdlib -static \
  -Wl,--image-base=0x10000000 -Wl,-e,_start \
  -o ../src/main/jniLibs/arm64-v8a/libtwoyi_loader.so native/twoyi_loader.c

"${CLANG_BIN}" -O2 -Wall -Wextra \
  -o ../src/main/jniLibs/arm64-v8a/libtwoyi_supervisor.so native/twoyi_supervisor.c

cargo xdk -t arm64-v8a -o ../src/main/jniLibs build $1
