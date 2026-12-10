#!/bin/sh
# telegram-call7-c build.
#   sh build.sh test     PC: ASan/UBSan build; DTLS against an OpenSSL server, SRTP against libsrtp2,
#                        whole call session both directions, JSON signalling check
#   sh build.sh pc       PC: only build BearSSL (third_party/bearssl) and the test binaries
#   sh build.sh symbian  cross-compile for S60 3rd Edition (N79 FP2 and N82 FP1). Needs the owner's
#                        Symbian toolchain and the RetroTLS libc shim: set SDK, TC and RTLS (see README)
#   sh build.sh          test, then symbian
# Dependencies on PC: gcc, python3, OpenSSL (libssl/libcrypto), libsrtp2.
set -e
cd "$(dirname "$0")"
ROOT=$(pwd)
BSSL=$ROOT/third_party/bearssl
BINC=$BSSL/inc
C277=$ROOT/third_party/call277
C277SRC=$(ls "$C277"/c277_*.c)
SRC="c7_dtls.c c7_srtp.c c7_json.c c7_session.c"
SDK=${SDK:-}     # Symbian SDK root with s60_32/ (N79 FP2) and csl-gcc/
TC=${TC:-}       # toolchain root with s60_31/ (N82 FP1) and csl-gcc/
RTLS=${RTLS:-}   # RetroTLS checkout (its libc/ shim: libc/symbian, libc/)

BR_DEFS="-DBR_USE_URANDOM=0 -DBR_USE_GETENTROPY=0 -DBR_USE_WIN32_RAND=0 \
 -DBR_USE_UNIX_TIME=0 -DBR_USE_WIN32_TIME=0 -DBR_RDRAND=0 -DBR_64=0 \
 -DBR_LOMUL=0 -DBR_INT128=0 -DBR_UMUL128=0 -DBR_LE_UNALIGNED=0 \
 -DBR_BE_UNALIGNED=0 -DBR_ARMEL_CORTEXM_GCC=0 -DBR_AES_X86NI=0 \
 -DBR_SSE2=0 -DBR_POWER8=0"

build_bearssl_pc() {
  mkdir -p build/pc/bearssl
  rm -f build/pc/bearssl/*.o build/pc/libbearssl.a
  for f in $(find "$BSSL/src" -name '*.c' | sort); do
    o=build/pc/bearssl/$(echo "${f#$BSSL/}" | sed 's|/|_|g; s|\.c$|.o|')
    gcc -std=gnu99 -O2 -Wall -DNDEBUG $BR_DEFS -I"$BINC" -I"$BSSL/src" -c "$f" -o "$o"
  done
  ar rcs build/pc/libbearssl.a build/pc/bearssl/*.o
}

build_pc() {
  [ -f build/pc/libbearssl.a ] || build_bearssl_pc
  mkdir -p build/pc
  CF="-std=gnu89 -Wall -Wextra -Wdeclaration-after-statement -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -I$BINC"
  # strict C89-ish check of the library itself
  for f in $SRC; do
    gcc -std=gnu89 -pedantic -Wno-long-long -Wall -Wextra -Wdeclaration-after-statement -O2 -I"$BINC" -I"$C277" \
      -c $f -o build/pc/$(basename $f .c).o
  done
  gcc $CF -std=gnu99 -o build/pc/dtls_peer tests/dtls_peer.c c7_dtls.c build/pc/libbearssl.a
  gcc $CF -o build/pc/fuzz_dtls tests/fuzz_dtls.c c7_dtls.c build/pc/libbearssl.a
  # SRTP vs RFC 3711 vectors + libsrtp2; session end to end vs OpenSSL DTLS server + libsrtp2
  gcc $CF -std=gnu99 -o build/pc/test_srtp tests/test_srtp.c build/pc/libbearssl.a -lsrtp2
  gcc $CF -std=gnu99 -Wno-unused-parameter -I"$C277" -o build/pc/test_session tests/test_session.c $SRC $C277SRC \
    build/pc/libbearssl.a -lsrtp2 -lssl -lcrypto
  gcc -O1 -g -Wall -o build/pc/dtls_server tests/dtls_server.c -lssl -lcrypto
}

run_tests() {
  python3 -I tests/run_tests.py build/pc
  ./build/pc/test_srtp
  ./build/pc/test_session
  python3 -I tests/check_json.py build/pc/v7_json.txt
}

build_symbian() {
  [ -n "$SDK" ] && [ -n "$TC" ] && [ -n "$RTLS" ] || { echo "symbian: set SDK, TC and RTLS"; exit 2; }
  for t in "fp2|$SDK/s60_32/|$SDK/csl-gcc/bin" "fp1|$TC/s60_31/|$TC/csl-gcc/bin"; do
    label=${t%%|*}; rest=${t#*|}; root=${rest%%|*}; bin=${rest#*|}
    (
      export EPOCROOT=$root
      export PATH=$bin:$PATH
      gccinc=$(dirname "$(arm-none-symbianelf-gcc -print-libgcc-file-name)")/include
      obj=build/$label
      rm -rf "$obj"; mkdir -p "$obj"
      for f in $SRC; do
        arm-none-symbianelf-gcc -std=gnu99 -O2 -fno-unit-at-a-time -march=armv5t -mapcs -msoft-float \
          -fexceptions -pipe -Wall -nostdinc -I"$RTLS/libc/symbian" -I"$RTLS/libc" -I"$gccinc" -I"$BINC" \
          -I"$C277" -DNDEBUG -D__SYMBIAN32__ -D__GCCE__ -D__EPOC32__ -D__MARM__ -D__EABI__ -D__MARM_ARMV5__ \
          -c "$f" -o "$obj/$(basename "$f" .c).o"
      done
      arm-none-symbianelf-ar rcs "$obj/call7.lib" "$obj"/*.o
      # no writable static data (pyd/DLL rule): .data and .bss must be empty
      arm-none-symbianelf-size "$obj"/*.o | tail -n +2 | while read -r text data bss rest; do
        [ "$data" = 0 ] && [ "$bss" = 0 ] || { echo "$label: writable static data: $data/$bss"; exit 1; }
      done
      echo "$label: $(wc -c <"$obj/call7.lib") bytes $obj/call7.lib"
    ) || { echo "$label: compile failed"; exit 1; }
  done
}

case ${1:-all} in
  pc) build_pc ;;
  test) build_pc; run_tests ;;
  symbian) build_symbian ;;
  all) build_pc; run_tests; build_symbian ;;
  *) echo "usage: build.sh [all|pc|test|symbian]"; exit 2 ;;
esac
