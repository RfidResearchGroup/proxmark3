#!/usr/bin/env bash

# For Python tests, uv will be used if present.
# You can forcibly ignore it with
# SKIPUV=1 ./pm3_tests.sh

# This is used to make sure that the language for the functions is english instead of the system default language.
LANG=C.UTF-8

PM3PATH="$(dirname "$0")/.."
cd "$PM3PATH" || exit 1

PYTHON=python3
if [ "${SKIPUV:-0}" != "1" ] && command -v uv >/dev/null 2>&1; then
  PYTHON="uv run --script"
fi

DICPATH="./client/dictionaries"
RESOURCEPATH="./client/resources"

SLOWTESTS=false
OPENCLTESTS=false
TESTALL=true
TESTMFKEY=false
TESTSTATICNESTED=false
TESTNONCE2KEY=false
TESTMFNONCEBRUTE=false
TESTMFDAESBRUTE=false
TESTMFULCDESBRUTE=false
TESTHITAG2CRACK=false
TESTCRYPTORF=false
TESTFPGACOMPRESS=false
TESTBOOTROM=false
TESTARMSRC=false
TESTCLIENT=false
TESTRECOVERY=false
TESTCOMMON=false

# https://medium.com/@Drew_Stokes/bash-argument-parsing-54f3b81a6a8f
PARAMS=""
while (( "$#" )); do
  case "$1" in
    -h|--help)
      echo """
Usage: $0 [--long] [--opencl] [--clientbin /path/to/proxmark3] [mfkey|nonce2key|mf_nonce_brute|staticnested|mfd_aes_brute|mfulc_des_brute|cryptorf|fpga_compress|bootrom|armsrc|client|recovery|common]
    --long:          Enable slow tests
    --opencl:        Enable tests requiring OpenCL (preferably a Nvidia GPU)
    --clientbin ...: Specify path to proxmark3 binary to test
    If no target given, all targets will be tested
"""
      exit 0
      ;;
    -l|--long)
      SLOWTESTS=true
      shift
      ;;
    --opencl)
      OPENCLTESTS=true
      shift
      ;;
    --clientbin)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        CLIENTBIN=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    cryptorf)
      TESTALL=false
      TESTCRYPTORF=true
      shift
      ;;
    mfkey)
      TESTALL=false
      TESTMFKEY=true
      shift
      ;;
    nonce2key)
      TESTALL=false
      TESTNONCE2KEY=true
      shift
      ;;
    mf_nonce_brute)
      TESTALL=false
      TESTMFNONCEBRUTE=true
      shift
      ;;
    staticnested)
      TESTALL=false
      TESTSTATICNESTED=true
      shift
      ;;
    mfd_aes_brute)
      TESTALL=false
      TESTMFDAESBRUTE=true
      shift
      ;;
    mfulc_des_brute)
      TESTALL=false
      TESTMFULCDESBRUTE=true
      shift
      ;;
    fpga_compress)
      TESTALL=false
      TESTFPGACOMPRESS=true
      shift
      ;;
    hitag2crack)
      TESTALL=false
      TESTHITAG2CRACK=true
      shift
      ;;
    bootrom)
      TESTALL=false
      TESTBOOTROM=true
      shift
      ;;
    armsrc)
      TESTALL=false
      TESTARMSRC=true
      shift
      ;;
    client)
      TESTALL=false
      TESTCLIENT=true
      shift
      ;;
    recovery)
      TESTALL=false
      TESTRECOVERY=true
      shift
      ;;
    common)
      TESTALL=false
      TESTCOMMON=true
      shift
      ;;
    -*|--*=) # unsupported flags
      echo "Error: Unsupported flag $1" >&2
      exit 1
      ;;
    *) # preserve positional arguments
      PARAMS="$PARAMS $1"
      shift
      ;;
  esac
done
# set positional arguments in their proper place
eval set -- "$PARAMS"

C_RED='\033[0;31m'
C_GREEN='\033[0;32m'
C_YELLOW='\033[0;33m'
C_BLUE='\033[0;34m'
C_NC='\033[0m' # No Color
C_OK='\xe2\x9c\x94\xef\xb8\x8f'
C_FAIL='\xe2\x9d\x8c'

# [opencl] title, file name or file wildcard to check
function CheckFileExist() {
  if [ "$1" == "opencl" ]; then
    local OPENCLTEST=true
    shift
  else
    local OPENCLTEST=false
  fi

  printf "%-40s" "$1 "

  if $OPENCLTEST && ! $OPENCLTESTS; then
    echo -e "[ ${C_YELLOW}SKIPPED${C_NC} ] ( opencl )"
    return 0
  fi

  if [ -f "$2" ]; then
    echo -e "[ ${C_GREEN}OK${C_NC} ] ${C_OK}"
    return 0
  fi

  if ls "$2" 1> /dev/null 2>&1; then
    echo -e "[ ${C_GREEN}OK${C_NC} ] ${C_OK}"
    return 0
  fi

  echo -e "[ ${C_RED}FAIL${C_NC} ] ${C_FAIL}"
  return 1
}

# [slow] [opencl] [retry] [ignore] <title> <command_line> <check_result_regex>
# slow:   test takes more than ~5s
# opencl: test requires OpenCL
# retry:  test repeated up to 3 times in case of failure
# ignore: test failure is not fatal
function CheckExecute() {
  if [ "$1" == "slow" ]; then
    local SLOWTEST=true
    shift
  else
    local SLOWTEST=false
  fi
  if [ "$1" == "opencl" ]; then
    local OPENCLTEST=true
    shift
  else
    local OPENCLTEST=false
  fi
  if [ "$1" == "retry" ]; then
    local RETRY="1 2 3 e"
    shift
  else
    local RETRY="e"
  fi
  if [ "$1" == "ignore" ]; then
    local IGNOREFAILURE=true
    shift
  else
    local IGNOREFAILURE=false
  fi

  printf "%-40s" "$1 "
  RESULT=0

  if $SLOWTEST && ! $SLOWTESTS; then
    echo -e "[ ${C_YELLOW}SKIPPED${C_NC} ] ( slow )"
    return $RESULT
  fi
  if $OPENCLTEST && ! $OPENCLTESTS; then
    echo -e "[ ${C_YELLOW}SKIPPED${C_NC} ] ( opencl )"
    return $RESULT
  fi

  start=$(date +%s)
  TIMEINFO=""
  for I in $RETRY
  do
    RES=$(eval "$2")
    end=$(date +%s)
    delta=$(expr $end - $start)
    if [ $delta -gt 2 ]; then
      TIMEINFO="  ($delta s)"
    fi
    if echo "$RES" | grep -E -q "$3"; then
      echo -e "[ ${C_GREEN}OK${C_NC} ] ${C_OK} $TIMEINFO"
      return $RESULT
    fi
    if [ ! $I == "e" ]; then echo "retry $I"; fi
  done

  RESULT=1
  if $IGNOREFAILURE; then
    echo -e "[ ${C_YELLOW}IGNORED${C_NC} ] $TIMEINFO"
    return 0
  fi

  echo -e "[ ${C_RED}FAIL${C_NC} ] ${C_FAIL} $TIMEINFO"
  echo -e "Execution trace:\n$RES"
  return $RESULT
}

# -l checks every string with the firmware decoder. Span multiple blocks.
function TestLogtext() (
  local tmp msg
  set -o pipefail
  tmp=$(mktemp -d) || return 1
  trap 'rm -f "$tmp/messages" "$tmp/blob"; rmdir "$tmp"' EXIT
  # Short local repeats favour a small dictionary, long cross-block repeats a large one.
  printf 'repeated message %03d\0\0' {1..64} > "$tmp/messages"
  "$FPGACPMPRESSBIN" -l "$tmp/messages" "$tmp/blob" | grep -F '( 7% budget )' || return 1
  msg=$(printf '%03d' {1..150})
  printf '%s\0' "$msg" "$msg" "$msg" > "$tmp/messages"
  "$FPGACPMPRESSBIN" -l "$tmp/messages" "$tmp/blob" | grep -F '( 11% budget )' || return 1
  # A whole message, including the NUL, must fit in one 512-byte block.
  printf '%0511d\0' 0 > "$tmp/messages"
  "$FPGACPMPRESSBIN" -l "$tmp/messages" "$tmp/blob" || return 1
  printf '%0512d\0' 0 > "$tmp/messages"
  "$FPGACPMPRESSBIN" -l "$tmp/messages" "$tmp/blob" 2>/dev/null && return 1
  printf 'missing terminator' > "$tmp/messages"
  "$FPGACPMPRESSBIN" -l "$tmp/messages" "$tmp/blob" 2>/dev/null && return 1
  head -c 4 "$tmp/blob"
)

echo -e "\n${C_BLUE}Iceman Proxmark3 test tool ${C_NC}\n"

echo -n "work directory: "
pwd

if [ "$TRAVIS_COMMIT" ]; then
  if [ "$TRAVIS_PULL_REQUEST" == "false" ]; then
    echo "Travis branch: $TRAVIS_BRANCH slug: $TRAVIS_REPO_SLUG commit: $TRAVIS_COMMIT"
  else
    echo "Travis pull request: $TRAVIS_PULL_REQUEST branch: $TRAVIS_BRANCH slug: $TRAVIS_PULL_REQUEST_SLUG commit: $TRAVIS_COMMIT"
  fi
fi

if command -v git >/dev/null && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo -n "git branch: "
  git describe --all
  echo -n "git sha: "
  git rev-parse HEAD
  echo ""
fi

while true; do
    if $TESTALL || $TESTCOMMON; then
      echo -e "\n${C_BLUE}Testing common:${C_NC}"
      if ! CheckFileExist "hardnested tables exists"       "$RESOURCEPATH/hardnested_tables/bitflip_0_001_states.bin.lz4"; then break; fi
      if ! CheckFileExist "simmodule fw file exists"       "$RESOURCEPATH/sim025.bin"; then break; fi
      if ! CheckFileExist "iCLASS dictionary exists"       "$DICPATH/iclass_default_keys.dic"; then break; fi
      if ! CheckFileExist "MFC dictionary exists"          "$DICPATH/mfc_default_keys.dic"; then break; fi
      if ! CheckFileExist "MFDES dictionary exists"        "$DICPATH/mfdes_default_keys.dic"; then break; fi
      if ! CheckFileExist "MFP dictionary exists"          "$DICPATH/mfp_default_keys.dic"; then break; fi
      if ! CheckFileExist "MFULC dictionary exists"        "$DICPATH/mfulc_default_keys.dic"; then break; fi
      if ! CheckFileExist "T55XX dictionary exists"        "$DICPATH/t55xx_default_pwds.dic"; then break; fi
      if ! CheckFileExist "HITAG2 dictionary exists"        "$DICPATH/ht2_default.dic"; then break; fi

      echo -e "\n${C_BLUE}Testing tools:${C_NC}"
      if ! CheckExecute "xorcheck test"                    "$PYTHON tools/xorcheck.py 04 00 80 64 ba" "final LRC XOR byte value: 5A"; then break; fi
      if ! CheckExecute "findbits test"                    "$PYTHON tools/findbits.py 73 0110010101110011" "Match at bit 9: 011001010"; then break; fi
      if ! CheckExecute "findbits_test test"               "$PYTHON tools/findbits_test.py 2>&1" "OK"; then break; fi
      if ! CheckExecute "dfc_converter test"               "$PYTHON tools/dfc_converter_test.py 2>&1" "OK"; then break; fi
      if ! CheckExecute "PM5 RTC tick test"                "$PYTHON tools/pm5_rtc_tick_test.py 2>&1" "RTC tick snapshot test: OK"; then break; fi
      if ! CheckExecute "pm3_eml_mfd test"                 "$PYTHON tools/mfc/pm3_eml_mfd_test.py 2>&1" "OK"; then break; fi
      if ! CheckExecute "recover_pk test"                  "$PYTHON tools/recover_pk.py selftests 2>&1" "Tests:.*\(.*ok.*"; then break; fi
      if ! CheckExecute "mkversion create test"            "tools/mkversion.sh --short" 'Iceman/'; then break; fi
    fi
    if $TESTALL || $TESTBOOTROM; then
      echo -e "\n${C_BLUE}Testing bootrom:${C_NC}"
      if ! CheckFileExist "bootrom exists"                 "./bootrom/obj/bootrom.elf"; then break; fi
    fi
    if $TESTALL || $TESTARMSRC; then
      echo -e "\n${C_BLUE}Testing armsrc:${C_NC}"
      if ! CheckFileExist "arm image exists"               "./armsrc/obj/fullimage.elf"; then break; fi
    fi
    if $TESTALL || $TESTRECOVERY; then
      echo -e "\n${C_BLUE}Testing recovery:${C_NC}"
      if ! CheckFileExist "recovery image exists"          "./recovery/recovery.bin"; then break; fi

    fi
    if $TESTALL || $TESTFPGACOMPRESS; then
      echo -e "\n${C_BLUE}Testing fpgacompress:${C_NC} ${FPGACPMPRESSBIN:=./tools/fpga_compress/fpga_compress}"
      if ! CheckFileExist "fpgacompress exists"            "$FPGACPMPRESSBIN"; then break; fi
      if ! CheckExecute "firmware log text round trip"     "TestLogtext" "^L4D1$"; then break; fi
    fi
    if $TESTALL || $TESTMFKEY; then
      echo -e "\n${C_BLUE}Testing mfkey:${C_NC} ${MFKEY32V2BIN:=./tools/mfc/card_reader/mfkey32v2} ${MFKEY32NESTEDBIN:=./tools/mfc/card_reader/mfkey32nested} ${MFKEY64BIN:=./tools/mfc/card_reader/mfkey64}"
      if ! CheckFileExist "mfkey32v2 exists"               "$MFKEY32V2BIN"; then break; fi
      if ! CheckFileExist "mfkey32nested exists"           "$MFKEY32NESTEDBIN"; then break; fi
      if ! CheckFileExist "mfkey64 exists"                 "$MFKEY64BIN"; then break; fi
      # Need a decent example for mfkey32...
      if ! CheckExecute "mfkey32v2 test"                   "$MFKEY32V2BIN 12345678 1AD8DF2B 1D316024 620EF048 30D6CB07 C52077E2 837AC61A" "Found Key: \[a0a1a2a3a4a5\]"; then break; fi
      if ! CheckExecute "mfkey32nested test"               "$MFKEY32NESTEDBIN 5C467F63 4bbf8a12 abb30bd1 46033966 adc18162" "Found Key: \[059e2905bfcc\]"; then break; fi
      if ! CheckExecute "mfkey64 test"                     "$MFKEY64BIN 9c599b32 82a4166c a1e458ce 6eea41e0 5cadf439" "Found Key: \[ffffffffffff\]"; then break; fi
      if ! CheckExecute "mfkey64 long trace test"          "$MFKEY64BIN 14579f69 ce844261 f8049ccb 0525c84f 9431cc40 7093df99 9972428ce2e8523f456b99c831e769dced09 8ca6827b ab797fd369e8b93a86776b40dae3ef686efd c3c381ba 49e2c9def4868d1777670e584c27230286f4 fbdcd7c1 4abd964b07d3563aa066ed0a2eac7f6312bf 9f9149ea" "Found Key: \[091e639cb715\]"; then break; fi
    fi
    if $TESTALL || $TESTSTATICNESTED; then
      echo -e "\n${C_BLUE}Testing staticnested:${C_NC} ${STATICNESTED0NTBIN:=./tools/mfc/card_only/staticnested_0nt} ${STATICNESTED1NTBIN:=./tools/mfc/card_only/staticnested_1nt} ${STATICNESTED2NTBIN:=./tools/mfc/card_only/staticnested_2nt} ${STATICNESTED2X1NTBIN:=./tools/mfc/card_only/staticnested_2x1nt_rf08s} ${STATICNESTED2X11KNTBIN:=./tools/mfc/card_only/staticnested_2x1nt_rf08s_1key}"
      if ! CheckFileExist "staticnested_0nt exists"            "$STATICNESTED0NTBIN"; then break; fi
      if ! CheckFileExist "staticnested_1nt exists"            "$STATICNESTED1NTBIN"; then break; fi
      if ! CheckFileExist "staticnested_2nt exists"            "$STATICNESTED2NTBIN"; then break; fi
      if ! CheckFileExist "staticnested_2x1nt_rf08s exists"    "$STATICNESTED2X1NTBIN"; then break; fi
      if ! CheckFileExist "staticnested_2x1nt_rf08s_1key exists" "$STATICNESTED2X11KNTBIN"; then break; fi
      # very slow one...
#      if ! CheckExecute slow "staticnested_0nt test"                "$STATICNESTED0NTBIN a13e4902 2e9e49fc 1111 . 7bfc7a5b 1110 a17e4902 50f2abc2 1101; rm keys.dic" "Key ffffffffffff found in 3 arrays"; then break; fi
      if ! CheckExecute "staticnested_1nt 1/2 test"            "$STATICNESTED1NTBIN 5c467f63 0 456ace4e da53428d 1001" "found 19823 keys"; then break; fi
      if ! CheckExecute "staticnested_1nt 2/2 test"            "$STATICNESTED1NTBIN 5c467f63 0 e56f9fa2 7a9616b6 1110" "found 34531 keys"; then break; fi
      if ! CheckExecute "staticnested_2nt test"                "$STATICNESTED2NTBIN 461dce03 7eef3586 7fa28c7e 322bc14d 7f62b3d6" "\[ 2 \].*ffffffffff40.*"; then break; fi
      if ! CheckExecute "staticnested_2x1nt_rf08s test"        "$STATICNESTED2X1NTBIN keys_5c467f63_00_456ace4e.dic keys_5c467f63_00_e56f9fa2.dic; rm keys_5c467f63_00_456ace4e.dic keys_5c467f63_00_e56f9fa2.dic; grep ffffffffff keys_5c467f63_00_456ace4e_filtered.dic" "fffffffffff1"; then break; fi
      if ! CheckExecute "staticnested_2x1nt_rf08s_1key test"        "$STATICNESTED2X11KNTBIN 456ace4e fffffffffff1 keys_5c467f63_00_e56f9fa2_filtered.dic; rm keys_5c467f63_00_456ace4e_filtered.dic keys_5c467f63_00_e56f9fa2_filtered.dic" "MATCH: key2=fffffffffff2"; then break; fi
    fi
    if $TESTALL || $TESTNONCE2KEY; then
      echo -e "\n${C_BLUE}Testing nonce2key:${C_NC} ${NONCE2KEYBIN:=./tools/mfc/card_only/nonce2key}"
      if ! CheckFileExist "nonce2key exists"               "$NONCE2KEYBIN"; then break; fi
      if ! CheckExecute "nonce2key test"                   "$NONCE2KEYBIN e9cadd9c a8bf4a12 a020a8285858b090 050f010607060e07 5693be6c00000000" "key recovered: fc00018778f7"; then break; fi
    fi
    if $TESTALL || $TESTMFNONCEBRUTE; then
      echo -e "\n${C_BLUE}Testing mf_nonce_brute:${C_NC} ${MFNONCEBRUTEBIN:=./tools/mfc/card_reader/mf_nonce_brute}"
      if ! CheckFileExist "mf_nonce_brute exists"          "$MFNONCEBRUTEBIN"; then break; fi
      if ! CheckExecute slow "mf_nonce_brute test 1/2"         "$MFNONCEBRUTEBIN 9c599b32 5a920d85 1011 98d76b77 d6c6e870 0000 ca7e0b63 0111 3e709c8a" "Key found \[.*ffffffffffff.*\]"; then break; fi
      if ! CheckExecute slow "mf_nonce_brute test 2/2"         "$MFNONCEBRUTEBIN 96519578 d7e3c6ac 0011 cd311951 9da49e49 0010 2bb22e00 0100 a4f7f398" "Key found \[.*3b7e4fd575ad.*\]"; then break; fi
    fi
    if $TESTALL || $TESTMFDAESBRUTE; then
      echo -e "\n${C_BLUE}Testing mfd_aes_brute:${C_NC} ${MFDASEBRUTEBIN:=./tools/mfd_aes_brute/mfd_aes_brute}"
      if ! CheckFileExist "mfd_aes_brute exists"          "$MFDASEBRUTEBIN"; then break; fi
      if ! CheckExecute slow "mfd_aes_brute test 1/2"         "$MFDASEBRUTEBIN 1629394800 bb6aea729414a5b1eff7b16328ce37fd 82f5f498dbc29f7570102397a2e5ef2b6dc14a864f665b3c54d11765af81e95c" "key.................... .*261C07A23F2BC8262F69F10A5BDF3764"; then break; fi
      if ! CheckExecute slow "mfd_aes_brute test 2/2"         "$MFDASEBRUTEBIN 1546300800 3fda933e2953ca5e6cfbbf95d1b51ddf 97fe4b5de24188458d102959b888938c988e96fb98469ce7426f50f108eaa583" "key.................... .*E757178E13516A4F3171BC6EA85E165A"; then break; fi
    fi
    if $TESTALL || $TESTMFULCDESBRUTE; then
      echo -e "\n${C_BLUE}Testing mfulc_des_brute:${C_NC} ${MFULCDESBRUTEBIN:=./tools/mfulc_des_brute/mfulc_des_brute}"
      if ! CheckFileExist "mfulc_des_brute exists"        "$MFULCDESBRUTEBIN"; then break; fi
      # USCUID-UL
      if ! CheckExecute "mfulc_des_brute test 1/3"        "$MFULCDESBRUTEBIN -c F35C740106ECED87 E9E0DC67B35919FC 00000000000000000000000000000000 2 4" "00000000404452420000000000000000"; then break; fi
      # ULCG
      if ! CheckExecute "mfulc_des_brute test 2/3"        "$MFULCDESBRUTEBIN -c 49C1603621CCAA72 8122262EF5FA8DEB 48444C4A4044524200000000544E5846 3 4" "48444C4A40445242204E4042544E5846"; then break; fi
      # Reader RndB nonce key recovery
      if ! CheckExecute "mfulc_des_brute test 3/3"        "$MFULCDESBRUTEBIN -r EC9C5CF763244367 2283BFE8DEBE1780922327794D0706EF 48444C4A4044524200000000544E5846 3 4" "48444C4A40445242204E4042544E5846"; then break; fi
    fi
    if $TESTALL || $TESTCRYPTORF; then
      echo -e "\n${C_BLUE}Testing CryptoRF sma:${C_NC} ${CRYPTRFBRUTEBIN:=./tools/cryptorf/sma} ${CRYPTRF_MULTI_BRUTEBIN:=./tools/cryptorf/sma_multi}"
      if ! CheckFileExist "sma exists"               "$CRYPTRFBRUTEBIN"; then break; fi
      if ! CheckFileExist "sma_multi exists"         "$CRYPTRF_MULTI_BRUTEBIN"; then break; fi
#      if ! CheckExecute slow  "sma test"             "$CRYPTRFBRUTEBIN ffffffffffffffff 1234567812345678 88c9d4466a501a87 dec2ee1b1c9276e9" "key found \[.*4f794a463ff81d81.*\]"; then break; fi
      if ! CheckExecute slow  "sma_multi test"       "$CRYPTRF_MULTI_BRUTEBIN ffffffffffffffff 1234567812345678 88c9d4466a501a87 dec2ee1b1c9276e9" "key found \[.*4f794a463ff81d81.*\]"; then break; fi
    fi
    # hitag2crack not yet part of "all"
    # if $TESTALL || $TESTHITAG2CRACK; then
    if $TESTHITAG2CRACK; then
      echo -e "\n${C_BLUE}Testing ht2crack2:${C_NC} ${HT2CRACK2PATH:=./tools/hitag2crack/crack2/}"
      if ! CheckFileExist "ht2crack2buildtable exists"     "$HT2CRACK2PATH/ht2crack2buildtable"; then break; fi
      if ! CheckFileExist "ht2crack2gentest exists"        "$HT2CRACK2PATH/ht2crack2gentest"; then break; fi
      if ! CheckFileExist "ht2crack2search exists"         "$HT2CRACK2PATH/ht2crack2search"; then break; fi
      if ! CheckFileExist "ht2crack2search_multi exists"   "$HT2CRACK2PATH/ht2crack2search_multi"; then break; fi
      # 1.5Tb tables are supposed to be absent, so it's just a fast check without real cracking
      if ! CheckExecute "ht2crack2 quick test"             "cd $HT2CRACK2PATH; ./ht2crack2gentest 1 && ./runalltests.sh; rm keystream*" "searching on bit"; then break; fi

      echo -e "\n${C_BLUE}Testing ht2crack3:${C_NC} ${HT2CRACK3PATH:=./tools/hitag2crack/crack3/}"
      if ! CheckFileExist "ht2crack3 exists"               "$HT2CRACK3PATH/ht2crack3"; then break; fi
      if ! CheckFileExist "ht2crack3test exists"           "$HT2CRACK3PATH/ht2crack3test"; then break; fi
      HT2CRACK3UID=AABBCCDD
      # Test fast only for HT2CRACK3KEY in begin of keyspace!
      HT2CRACK3KEY=000102030405
      HT2CRACK3N=32
      HT2CRACK3NRAR=hitag2_${HT2CRACK3UID}_nrar_${HT2CRACK3N}emul.txt
      if ! CheckExecute "ht2crack3 gen testfile"           "cd $HT2CRACK3PATH; $PYTHON ../hitag2_gen_nRaR.py $HT2CRACK3KEY $HT2CRACK3UID $HT2CRACK3N > $HT2CRACK3NRAR && echo SUCCESS" "SUCCESS"; then break; fi
      if ! CheckExecute "ht2crack3test test"               "cd $HT2CRACK3PATH; ./ht2crack3test $HT2CRACK3NRAR $HT2CRACK3KEY $HT2CRACK3UID|grep -v SUCCESS||echo SUCCESS" "SUCCESS"; then break; fi
      if ! CheckExecute "ht2crack3 test"                   "cd $HT2CRACK3PATH; ./ht2crack3 $HT2CRACK3UID $HT2CRACK3NRAR |grep -E -v '(trying|partial)'" "key = $HT2CRACK3KEY"; then break; fi
      if ! CheckExecute "ht2crack3 rm testfile"            "cd $HT2CRACK3PATH; rm $HT2CRACK3NRAR && echo SUCCESS" "SUCCESS"; then break; fi

      echo -e "\n${C_BLUE}Testing ht2crack4:${C_NC} ${HT2CRACK4PATH:=./tools/hitag2crack/crack4/}"
      if ! CheckFileExist "ht2crack4 exists"               "$HT2CRACK4PATH/ht2crack4"; then break; fi
      HT2CRACK4UID=12345678
      HT2CRACK4KEY=AABBCCDDEEFF
      HT2CRACK4N=32
      HT2CRACK4NRAR=hitag2_${HT2CRACK4UID}_nrar_${HT2CRACK4N}emul.txt
      # The success is probabilistic: a fresh random nRaR file is required for each run
      # Order of magnitude to crack it: ~15s -> tagged as "slow"
      if ! CheckExecute slow retry ignore "ht2crack4 test" "cd $HT2CRACK4PATH; \
                                                            $PYTHON ../hitag2_gen_nRaR.py $HT2CRACK4KEY $HT2CRACK4UID $HT2CRACK4N > $HT2CRACK4NRAR; \
                                                            ./ht2crack4 -u $HT2CRACK4UID -n $HT2CRACK4NRAR -N 16 -t 500000 2>&1; \
                                                            rm $HT2CRACK4NRAR" "key = $HT2CRACK4KEY"; then break; fi

      echo -e "\n${C_BLUE}Testing ht2crack5:${C_NC} ${HT2CRACK5PATH:=./tools/hitag2crack/crack5/}"
      if ! CheckFileExist "ht2crack5 exists"               "$HT2CRACK5PATH/ht2crack5"; then break; fi
      HT2CRACK5UID=12345678
      HT2CRACK5KEY=AABBCCDDEEFF
      # The speed depends on the nRaR so we'll use two pairs known to work fast
      HT2CRACK5NRAR="71DA20AA 7EFDF3FA 2A4265F9 59653B07"
      # Order of magnitude to crack it: ~12s on 1 core, ~3s on 4 cores -> tagged as "slow"
      if ! CheckExecute slow "ht2crack5 test"              "cd $HT2CRACK5PATH; ./ht2crack5 $HT2CRACK5UID $HT2CRACK5NRAR" "Key: $HT2CRACK5KEY"; then break; fi

      echo -e "\n${C_BLUE}Testing ht2crack5opencl:${C_NC} ${HT2CRACK5OPENCLPATH:=./tools/hitag2crack/crack5opencl/}"
      if ! CheckFileExist opencl "ht2crack5opencl exists"            "$HT2CRACK5OPENCLPATH/ht2crack5opencl"; then break; fi
      HT2CRACK5OPENCLUID=12345678
      HT2CRACK5OPENCLKEY=AABBCCDDEEFF
      # The speed depends on the nRaR so we'll use two pairs known to work fast
      HT2CRACK5OPENCLNRAR="B438220C 944FFD74 942C59E3 3D450B34"
      # Order of magnitude to crack it: ~15s -> tagged as "slow"
      if ! CheckExecute slow opencl "ht2crack5opencl test"     "cd $HT2CRACK5OPENCLPATH; ./ht2crack5opencl $HT2CRACK5OPENCLUID $HT2CRACK5OPENCLNRAR" "Key found.*$HT2CRACK5OPENCLKEY"; then break; fi
    fi
    if $TESTALL || $TESTCLIENT; then
      echo -e "\n${C_BLUE}Testing client:${C_NC} ${CLIENTBIN:=./client/proxmark3}"
      if ! CheckFileExist "proxmark3 exists"               "$CLIENTBIN"; then break; fi
      # Avoid mangling history and logs
      CLIENTBIN="$CLIENTBIN --incognito"
      echo -e "\n${C_BLUE}Testing basic help:${C_NC}"
      if ! CheckExecute "proxmark help"                    "$CLIENTBIN -h" "wait"; then break; fi
      if ! CheckExecute "proxmark help text ISO7816"       "$CLIENTBIN -t 2>&1" "ISO7816"; then break; fi
      if ! CheckExecute "proxmark help text hardnested"    "$CLIENTBIN -t 2>&1" "hardnested"; then break; fi
      if ! CheckExecute "proxmark full help dump"          "$CLIENTBIN --fulltext 2>&1" "Full help dump done"; then break; fi
      if ! CheckExecute "proxmark help to json"            "$CLIENTBIN --fulltext 2>/dev/null | $PYTHON client/pyscripts/pm3_help2json.py - -" '"command": "hf 14a list"'; then break; fi
      if ! CheckExecute "proxmark multi cmds 1/2"          "$CLIENTBIN -c 'rem foo;rem bar'" "remark: foo"; then break; fi
      if ! CheckExecute "proxmark multi cmds 2/2"          "$CLIENTBIN -c 'rem foo;rem bar'" "remark: bar"; then break; fi
      if ! CheckExecute "proxmark multi stdin 1/4"         "echo 'rem foo;rem bar;quit' |$CLIENTBIN" "remark: foo"; then break; fi
      if ! CheckExecute "proxmark multi stdin 2/4"         "echo 'rem foo;rem bar;quit' |$CLIENTBIN" "remark: bar"; then break; fi
      if ! CheckExecute "proxmark multi stdin 3/4"         "echo -e 'rem foo\nrem bar;quit' |$CLIENTBIN" "remark: foo"; then break; fi
      if ! CheckExecute "proxmark multi stdin 4/4"         "echo -e 'rem foo\nrem bar;quit' |$CLIENTBIN" "remark: bar"; then break; fi

      echo -e "\n${C_BLUE}Testing preferences:${C_NC}"
      PREFSDIR=$(mktemp -d)
      # the Windows client can't read MSYS paths
      if command -v cygpath >/dev/null 2>&1; then PREFSDIR=$(cygpath -m "$PREFSDIR"); fi
      if ! CheckExecute "prefs savepaths several"          "$CLIENTBIN -c 'prefs set savepaths --def client --dump tools --trace doc' 2>&1 | grep -c '( new )'" "^3$"; then break; fi
      if ! CheckExecute "prefs savepaths missing"          "$CLIENTBIN -c 'prefs set savepaths --dump client; prefs set savepaths --dump $PREFSDIR/new; prefs get savepaths' 2>&1" "\]  +dump save path\.+ client"; then break; fi
      if ! CheckExecute "prefs savepaths create"           "$CLIENTBIN -c 'prefs set savepaths --dump $PREFSDIR/new -c' 2>&1; rmdir $PREFSDIR/new && echo created" "^created$"; then break; fi
      if ! CheckExecute "prefs savepaths trace save"       "$CLIENTBIN -c 'prefs set savepaths --def $PREFSDIR --trace $PREFSDIR/new -c; trace load -f traces/hf_14a_mfu.trace; trace save -1 -f test' 2>&1; rm $PREFSDIR/new/test.trace && rmdir $PREFSDIR/new && echo saved" "^saved$"; then break; fi
      if ! CheckExecute "prefs savepaths dump save"        "$CLIENTBIN -c 'prefs set savepaths --def $PREFSDIR --dump $PREFSDIR/new -c; wiegand downgrade --new 068F80A8C0 --dg legacy' 2>&1; rm $PREFSDIR/new/*.bin $PREFSDIR/new/*.json && rmdir $PREFSDIR/new && echo saved" "^saved$"; then break; fi
      if ! CheckExecute "prefs savepaths create none"      "$CLIENTBIN -c 'prefs set savepaths --def $PREFSDIR/new --dump Makefile -c' 2>&1; rmdir $PREFSDIR && echo empty" "^empty$"; then break; fi

      echo -e "\n${C_BLUE}Testing scripts:${C_NC}"
      if ! CheckExecute "script run cmdscript"             "$CLIENTBIN -c 'script run example.cmd'" "remark: world"; then break; fi
      if ! CheckExecute "script run luascript"             "$CLIENTBIN -c 'script run data_hex_crc -d 010203040506070809'" "CDMA2000.*7B02"; then break; fi

      CheckExecute ignore "check Python support"        "$CLIENTBIN -c 'hw version'" "Python script.*present"
      if [ $RESULT -eq 0 ]; then
        if ! CheckExecute "script run pyscript"              "$CLIENTBIN -c 'script run parity.py 10 1234'" "Even parity"; then break; fi
      fi

      echo -e "\n${C_BLUE}Testing data manipulation:${C_NC}"
      if ! CheckExecute "reveng readline test"    "$CLIENTBIN -c 'reveng -h;reveng -D'" "CRC-64/GO-ISO"; then break; fi
      if ! CheckExecute "reveng -g test"          "$CLIENTBIN -c 'reveng -g abda202c'" "CRC-16/ISO-IEC-14443-3-A"; then break; fi
      if ! CheckExecute "reveng -w test"          "$CLIENTBIN -c 'reveng -w 8 -s 01020304e3 010204039d'" "CRC-8/SMBUS"; then break; fi
      if ! CheckExecute "data qrcode ascii test"  "$CLIENTBIN -c 'data qrcode -d aa --ascii'" "##"; then break; fi
      if ! CheckExecute "data qrcode repeated -d" "$CLIENTBIN -c 'data qrcode -d aa -d bb' 2>&1" "excess option -d\\|--data"; then break; fi
      if ! CheckExecute "data qrcode invalid hex" "$CLIENTBIN -c 'data qrcode -d zz' 2>&1" "QR data must contain only hex characters"; then break; fi
      if ! CheckExecute "data qrcode odd hex"     "$CLIENTBIN -c 'data qrcode -d a' 2>&1" "QR data must contain an even number of hex digits"; then break; fi
      if ! CheckExecute "data qrcode spaced hex"  "$CLIENTBIN -c 'data qrcode -d \"aa bb\"' 2>&1" "Spaces are not supported; encode a space byte as 20"; then break; fi
      if ! CheckExecute "data modulation keeps trace" "$CLIENTBIN -c 'data load -f traces/lf_Q5_mod-psk1-32-4.pm3; data modulation; data autocorr -w 99999'" "smaller than trace \\( 20000 samples \\)"; then break; fi
      if ! CheckExecute "data rawdemod fs clock range"           "$CLIENTBIN -c 'data rawdemod --fs -c 300' 2>&1" "Clock and field clocks must be 0 - 255"; then break; fi
      if ! CheckExecute "data rawdemod ar samples"               "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_keri.pm3; data setdebugmode -1; data rawdemod --ar --samples 1000' 2>&1" "maxLen 1000"; then break; fi
      if ! CheckExecute "data rawdemod am max errors"            "$CLIENTBIN -c 'data load -f traces/lf_EM4102-1.pm3; data setdebugmode -1; data rawdemod --am --max 300' 2>&1" "maxErr 300"; then break; fi
      if ! CheckExecute "mfu pwdgen test"         "$CLIENTBIN -c 'hf mfu pwdgen --test'" "Selftest ok"; then break; fi
      if ! CheckExecute "mfu pwdgen philips"      "$CLIENTBIN -c 'hf mfu pwdgen --uid 040D4B5AC57181 --mfg 3231303632382035324D'" "Philips Toothbrush\\.{2} FBCFACC1"; then break; fi
      if ! CheckExecute "mfu keygen test"         "$CLIENTBIN -c 'hf mfu keygen --uid 11223344556677'" "80 B1 C2 71 D8 A0"; then break; fi
      if ! CheckExecute "jooki encode test"       "$CLIENTBIN -c 'hf jooki encode --test'" "04 28 F4 DA F0 4A 81  \( ok \)"; then break; fi
      if ! CheckExecute "vigik signature selftest" "$CLIENTBIN -c 'hf mf view --selftest'" "selftest \\( ok \\)"; then break; fi
      if ! CheckExecute "transit mfc selftest"      "$CLIENTBIN -c 'hf mf view --selftest'" "Transit selftest \\( ok \\)"; then break; fi
      if ! CheckExecute "transit mfdes selftest"    "$CLIENTBIN -c 'hf mfdes view --selftest'" "Transit selftest \\( ok \\)"; then break; fi
      if ! CheckExecute "transit mfu selftest"      "$CLIENTBIN -c 'hf mfu view --selftest'" "Transit selftest \\( ok \\)"; then break; fi
      if ! CheckExecute "transit st25tb selftest"   "$CLIENTBIN -c 'hf 14b view --selftest'" "Transit selftest \\( ok \\)"; then break; fi
      if ! CheckExecute "transit felica selftest"   "$CLIENTBIN -c 'hf felica dump --selftest'" "Transit selftest \\( ok \\)"; then break; fi
      if ! CheckExecute "transit calypso selftest"  "$CLIENTBIN -c 'hf calypso info --selftest'" "Transit selftest \\( ok \\)"; then break; fi
      if ! CheckExecute "transit cepas selftest"    "$CLIENTBIN -c 'hf cepas view --selftest'" "EZ-Link selftest \\( ok \\)"; then break; fi
      if ! CheckExecute "easycard selftest"         "$CLIENTBIN -c 'hf easycard view --selftest'" "EasyCard chip selftest \\( ok \\)"; then break; fi
      if ! CheckExecute "geldkarte selftest"        "$CLIENTBIN -c 'hf geldkarte view --selftest'" "GeldKarte selftest \\( ok \\)"; then break; fi
      if ! CheckExecute "transit ksx6924 selftest"  "$CLIENTBIN -c 'hf ksx6924 info --selftest'" "KS X 6924 selftest \\( ok \\)"; then break; fi
      if ! CheckExecute "transit china selftest"    "$CLIENTBIN -c 'hf gp transit view --selftest'" "Transit selftest \\( ok \\)"; then break; fi
      if ! CheckExecute "analyse regex selftest"  "$CLIENTBIN -c 'analyse regex --test'" "Tests \( ok \)"; then break; fi
      if ! CheckExecute "analyse taginfo list"    "$CLIENTBIN -c 'analyse taginfo -f traces/taginfo_scans.xml'" "3 \| 2026-10-04 12:02:00 \| 04:11:22:33:44:55:66 \| 4 x 4 "; then break; fi
      if ! CheckExecute "analyse taginfo keys"    "$CLIENTBIN -c 'analyse taginfo -f traces/taginfo_scans.xml --scan 1'" "7 \| A0 A1 A2 A3 A4 A5 FF 07 80 69 B0 B1 B2 B3 B4 B5"; then break; fi
      if ! CheckExecute "taginfo load first scan" "$CLIENTBIN -c 'hf mf view -f traces/taginfo_scans.xml'" "3 scans in file, using scan 1"; then break; fi
      if ! CheckExecute "hf 15 implant selftest"  "$CLIENTBIN -c 'hf 15 implant --test'" "Tests \( ok \)"; then break; fi
      if ! CheckExecute "hf gp selftest"          "$CLIENTBIN -c 'hf gp test'" "Tests \( ok \)"; then break; fi
      if ! CheckExecute "trace load/list 14a"     "$CLIENTBIN -c 'trace load -f traces/hf_14a_mfu.trace; trace list -1 -t 14a;'" "READBLOCK\(8\)"; then break; fi
      if ! CheckExecute "trace load/list x"       "$CLIENTBIN -c 'trace load -f traces/hf_14a_mfu.trace; trace list -x1 -t 14a;'" "0.0101840425"; then break; fi
      if ! CheckExecute "trace list 7816 T=0 apdu"  "$CLIENTBIN -c 'trace load -f traces/smart_7816.trace; trace list -1 -t 7816;'" "A0  A4  00  00  02  3F  00 .*SELECT FILE"; then break; fi
      if ! CheckExecute "trace list 7816 getresp"   "$CLIENTBIN -c 'trace load -f traces/smart_7816.trace; trace list -1 -t 7816;'" "A0  C0  00  00  22 .*GET RESPONSE"; then break; fi
      if ! CheckExecute "trace list 7816 T=1 block" "$CLIENTBIN -c 'trace load -f traces/smart_7816.trace; trace list -1 -t 7816;'" "I-block N\(S\)=0"; then break; fi
      if ! CheckExecute "trace list 14a five byte answer" "$CLIENTBIN -c 'trace load -f traces/hf_visa_apple_ecp.trace; trace list -1 -t 14a;'" "Tag [|]03  69  86  03  19 +[|]  ok"; then break; fi
      if ! CheckExecute "trace list 14b slots"         "$CLIENTBIN -c 'trace load -f traces/hf_14b_reader.trace; trace list -1 -t 14b;'" "05  00  08  39  73 +[|]  ok [|] 1 slot WUPB"; then break; fi
      if ! CheckExecute "trace list 14b xerox wup2"    "$CLIENTBIN -c 'trace load -f traces/hf_14b_xerox_info.trace; trace list -1 -t 14b;'" "5D  37  21  71  71 +[|]  ok [|] XEROX WUP2"; then break; fi
      if ! CheckExecute "trace list 14b slot nack"     "$CLIENTBIN -c 'trace load -f traces/hf_14b_xerox_info.trace; trace list -1 -t 14b;'" "Rdr [|]A7 +[|] +[|] Slot 3 NACK"; then break; fi
      if ! CheckExecute "trace list seos pps crc"      "$CLIENTBIN -c 'trace load -f traces/hf_seos_sniff_fc54_cn64001.trace; trace list -1 -t seos;'" "D0  11  00  52  A6 +[|]  ok [|] PPS"; then break; fi
      if ! CheckExecute "trace list ht2 long frames"   "$CLIENTBIN -c 'trace load -f traces/hf_visa_apple_normal.trace; trace list -1 -t ht2;'" "131146992 [|] +131147472 [|] Rdr [|] 07 +[|] +8 [|]"; then break; fi
      if ! CheckExecute "trace list iclass check success" "$CLIENTBIN -c 'trace load -f traces/hf_iclass_sniff.trace; trace list -1 -t iclass;'" "Tag [|]50  47  EF  4A +[|] +[|] CHECK SUCCESS"; then break; fi
      if ! CheckExecute "trace list 14a timeslot read" "$CLIENTBIN -c 'trace load -f traces/hf_14a_ictel_info.trace; trace list -1 -t 14a;'" "Rdr [|]20  38  00  95  BD +[|] B ok[|] READ BLOCK\(7\) CID 0"; then break; fi
      if ! CheckExecute "smart pps help"            "$CLIENTBIN -c 'smart pps -h'" "select protocol T=1"; then break; fi
      if ! CheckExecute "smart raw help t1"         "$CLIENTBIN -c 'smart raw -h'" "use protocol T=1"; then break; fi
      if ! CheckExecute "smart ccid help"           "$CLIENTBIN -c 'smart ccid -h'" "plain contact card, no SAM handling"; then break; fi
      if ! CheckExecute "nfc decode test oob"             "$CLIENTBIN -c 'nfc decode -d DA2010016170706C69636174696F6E2F766E642E626C7565746F6F74682E65702E6F6F62301000649201B96DFB0709466C65782032'" "Flex 2"; then break; fi
      if ! CheckExecute "nfc decode test device info"     "$CLIENTBIN -c 'nfc decode -d d1025744690004536f6e79010752432d533338300220426c61636b204e46432052656164657220636f6e6e656374656420746f2050430310123e4567e89b12d3a45642665544000004124e464320506f72742d3130302076312e3032'" "NFC Port-100 v1.02"; then break; fi
      if ! CheckExecute "nfc decode test wifi wsc"        "$CLIENTBIN -c 'nfc decode -d d2174d6170706c69636174696f6e2f766e642e7766612e777363100e002f10260001011045000474657374100300020020100f000200081027000870617373776f726410200006ffffffffffff103c0001031001000200061049000600372a000120104a000110'" "WFA Version2\.\.\.\. 2\.0"; then break; fi
      if ! CheckExecute "nfc decode test vcard"           "$CLIENTBIN -c 'nfc decode -d d20ca3746578742f782d7643617264424547494e3a56434152440a56455253494f4e3a332e300a4e3a43687269733b4963656d616e3b3b3b0a464e3a476f7468656e627572670a5245563a323032312d30362d32345432303a31353a30385a0a6974656d322e582d4142444154453b747970653d707265663a323032302d30362d32340a4954454d322e582d41424c4142454c3a5f24213c416e6e69766572736172793e21245f0a454e443a56434152440a'" "END:VCARD"; then break; fi
      if ! CheckExecute "nfc decode test apple wallet"    "$CLIENTBIN -c 'nfc decode -d 031AD10116550077616C6C65743A2F2F61637469766174652F6E6663FE'" "activate/nfc"; then break; fi
      if ! CheckExecute "nfc decode test signature"       "$CLIENTBIN -c 'nfc decode -d 03FF010194113870696C65742E65653A656B616172743A3266195F26063132303832325904202020205F28033233335F2701316E1B5A13333038363439303039303030323636343030355304EBF2CE704103000000AC536967010200803A2448FCA7D354A654A81BD021150D1A152D1DF4D7A55D2B771F12F094EAB6E5E10F2617A2F8DAD4FD38AFF8EA39B71C19BD42618CDA86EE7E144636C8E0E7CFC4096E19C3680E09C78A0CDBC05DA2D698E551D5D709717655E56FE3676880B897D2C70DF5F06ECE07C71435255144F8EE41AF110E7B180DA0E6C22FB8FDEF61800025687474703A2F2F70696C65742E65652F6372742F33303836343930302D303030312E637274FE'" "30864900-0001.crt"; then break; fi
      if ! CheckExecute "nfc decode test signature v2"    "$CLIENTBIN -c 'nfc decode -d d10346536967200b020040000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f00'" "certificates count : 0"; then break; fi
      if ! CheckExecute "nfc decode signature v2 certificates"    "$CLIENTBIN -c 'nfc decode -d d10375536967200b020040000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f820005aabbccddee0010c0c1c2c3c4c5c6c7c8c9cacbcccdcecf0014687474703a2f2f6578616d706c652e636f6d2f63'" "certificate uri \[20\]: http://example\.com/c"; then break; fi
      if ! CheckExecute "nfc decode signature v2 uri"             "$CLIENTBIN -c 'nfc decode -d d10321536967208b020014687474703a2f2f6578616d706c652e636f6d2f73010005aabbccddee'" "certificate 1 \[5\]: AABBCCDDEE"; then break; fi
      if ! CheckExecute "nfc decode signature cut short"          "$CLIENTBIN -c 'nfc decode -d d1030a536967200b0200400001020304'" "Signature record is cut short"; then break; fi
      if ! CheckExecute "nfc decode test openprinter tag" "$CLIENTBIN -c 'nfc decode -d 03FF012F91013A55046E756D616B6572732E636F6D2F70726F64756374732F6162732D66696C616D656E743F76617269616E743D3436393434323937333836323932521CD26170706C69636174696F6E2F766E642E6F70656E7072696E74746167A10218AFBF041B000007D0FCAB45F9080009020A70414253204C656D6F6E2059656C6C6F770B684E756D616B6572730E1A69094200101903E81119041A1218F01343F9A800181DF93C29182218F01823190104182418AA1825185A18261864FF00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000A000000000000000000000000000000000000000000000000000000000000000000000FE'" "application/vnd.openprinttag"; then break; fi
      if ! CheckExecute "nfc decode null tlv run"                "$CLIENTBIN -c 'nfc decode -d 0000000300FE'" "NDEF NULL block --- x 3"; then break; fi
      if ! CheckExecute "nfc decode lock control"                "$CLIENTBIN -c 'nfc decode -d 0103A01044FE'" "number of bytes that each dynamic lock bit locks\.\.\. 16"; then break; fi
      if ! CheckExecute "nfc decode lock control size 0"         "$CLIENTBIN -c 'nfc decode -d 0103A00044FE'" "Lock Area size in bits\.{10} 256 \( 32 bytes \)"; then break; fi
      if ! CheckExecute "nfc decode memory control"              "$CLIENTBIN -c 'nfc decode -d 0203A03044FE'" "Reserved area size in bytes\.{5} 48"; then break; fi
      # synthetic car key records, not read from a real key
      if ! CheckExecute "nfc decode nxp car key"                 "$CLIENTBIN -c 'nfc decode -d d40b166e78702e636f6d3a6b6c6c39300000a8c64b37891148406666666666262740014b'" "Position\.{8} 48\.137000, 11\.575000"; then break; fi
      if ! CheckExecute "nfc decode nxp car key bad position"    "$CLIENTBIN -c 'nfc decode -d d40b166e78702e636f6d3a6b6c6c39300000000000000000f87f6666666666262740014b'" "Position\.{8} invalid"; then break; fi

      if ! CheckExecute "wiegand list usage"              "$CLIENTBIN -c 'wiegand list -h'" "wiegand list \[-h\]"; then break; fi
      if ! CheckExecute "wiegand encode new"              "$CLIENTBIN -c 'wiegand encode -w H10301 --fc 123 --cn 4567 --new'" "New PACS\\.{9} 0x 06BD88EB80"; then break; fi
      if ! CheckExecute "wiegand encode all formats"      "$CLIENTBIN -c 'wiegand encode --fc 101 --cn 1337'" "IR56 +Inner Range 56-bit +-> 6500000539"; then break; fi
      if ! CheckExecute "wiegand encode bin"              "$CLIENTBIN -c 'wiegand encode --bin 1'" "Wiegand raw\\.{4} 03"; then break; fi
      if ! CheckExecute "wiegand encode new bin"          "$CLIENTBIN -c 'wiegand encode --bin 1 --new'" "New PACS\\.{9} 0x 0780"; then break; fi
      if ! CheckExecute "wiegand encode new bin hdr"      "$CLIENTBIN -c 'wiegand encode --bin 1 --new --verbose'" "New PACS"; then break; fi
      if ! CheckExecute "wiegand encode new bin pad"      "$CLIENTBIN -c 'wiegand encode --bin 1 --new --verbose'" "With Sentinel\\.{4} 0b 00000011 \\( 8-bit \\)"; then break; fi
      if ! CheckExecute "wiegand encode new bin raw"      "$CLIENTBIN -c 'wiegand encode --bin 1 --new --verbose'" "Wiegand --raw\\.{4} 0x 03"; then break; fi
      if ! CheckExecute "wiegand encode new bin bin"      "$CLIENTBIN -c 'wiegand encode --bin 1 --new --verbose'" "Without Sentinel\\. 0b 1 \\( 1-bit \\)"; then break; fi
      if ! CheckExecute "wiegand encode bin 96-bit"         "PAT=\$(printf '01%.0s' {1..48}); $CLIENTBIN -c \"wiegand encode --bin \$PAT\"" "Wiegand raw\\.{4} 01555555555555555555555555"; then break; fi
      if ! CheckExecute "wiegand encode new bin 96-bit"     "PAT=\$(printf '01%.0s' {1..48}); $CLIENTBIN -c \"wiegand encode --bin \$PAT --new\"" "New PACS\\.{9} 0x 00555555555555555555555555"; then break; fi
      if ! CheckExecute "wiegand decode tecom26"          "$CLIENTBIN -c 'wiegand decode --bin 10001011000000000100001100'" "Tecom 26-bit +FC: 22  CN: 134  parity"; then break; fi
      if ! CheckExecute "wiegand encode new bin 96-bit pad" "PAT=\$(printf '01%.0s' {1..48}); $CLIENTBIN -c \"wiegand encode --bin \$PAT --new --verbose\"" "With Sentinel\\.{4} 0b 00000001010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101 \\( 104-bit \\)"; then break; fi
      if ! CheckExecute "wiegand encode new bin 96-bit raw" "PAT=\$(printf '01%.0s' {1..48}); $CLIENTBIN -c \"wiegand encode --bin \$PAT --new --verbose\"" "Wiegand --raw\\.{4} 0x 01555555555555555555555555"; then break; fi
      if ! CheckExecute "wiegand encode new 48-bit"       "$CLIENTBIN -c 'wiegand encode -w C1k48s --fc 42069 --cn 42069 --new'" "New PACS\\.{9} 0x 0000A4550148AB"; then break; fi
      if ! CheckExecute "wiegand decode raw over 96-bit"  "$CLIENTBIN -c 'wiegand decode --raw 01555555555555555555555555' 2>&1" "Raw hex decode supports up to 96 Wiegand bits"; then break; fi
      if ! CheckExecute "wiegand encode HCP32 max"               "$CLIENTBIN -c 'wiegand encode -w HCP32 --cn 16777215 --new'" "New PACS\\.{9} 0x 007FFFFF80"; then break; fi
      if ! CheckExecute "wiegand decode HCP32 max"               "$CLIENTBIN -c 'wiegand decode --new 007FFFFF80'" "\[HCP32 +\] HID Check Point 32-bit +CN: 16777215"; then break; fi
      if ! CheckExecute "wiegand encode HPP32 max"               "$CLIENTBIN -c 'wiegand encode -w HPP32 --fc 4095 --cn 262143 --new'" "New PACS\\.{9} 0x 007FFFFFFE"; then break; fi
      if ! CheckExecute "wiegand decode HPP32 max"               "$CLIENTBIN -c 'wiegand decode --new 007FFFFFFE'" "\[HPP32 +\] HID Hewlett-Packard 32-bit +FC: 4095  CN: 262143"; then break; fi
      if ! CheckExecute "wiegand encode HPP32 over max"          "$CLIENTBIN -c 'wiegand encode -w HPP32 --fc 1 --cn 262144' 2>&1" "could not be encoded in the selected format"; then break; fi
      if ! CheckExecute "wiegand encode Optus34 max"             "$CLIENTBIN -c 'wiegand encode -w Optus34 --fc 2047 --cn 65535 --new'" "New PACS\\.{9} 0x 067FFF83FF80"; then break; fi
      if ! CheckExecute "wiegand decode Optus34 max"             "$CLIENTBIN -c 'wiegand decode --new 067FFF83FF80'" "\[Optus34 +\] Indala Optus 34-bit +FC: 2047  CN: 65535"; then break; fi
      if ! CheckExecute "wiegand encode SMP34 max"               "$CLIENTBIN -c 'wiegand encode -w SMP34 --fc 8191 --cn 65535 --issue 7 --new'" "New PACS\\.{9} 0x 067FFFFFFF80"; then break; fi
      if ! CheckExecute "wiegand decode SMP34 max"               "$CLIENTBIN -c 'wiegand decode --new 067FFFFFFF80'" "\[SMP34 +\] Cardkey Smartpass 34-bit +FC: 8191  CN: 65535  Issue: 7"; then break; fi
      if ! CheckExecute "wiegand encode S12906b max"             "$CLIENTBIN -c 'wiegand encode -w S12906b --fc 217 --cn 16777215 --new'" "New PACS\\.{9} 0x 046CDFFFFFE0"; then break; fi
      if ! CheckExecute "wiegand decode S12906b max"             "$CLIENTBIN -c 'wiegand decode --new 046CDFFFFFE0'" "\[S12906b +\] HID Simplex Grinnell 36-bit +FC: 217  CN: 16777215  parity \( ok \)"; then break; fi
      if ! CheckExecute "wiegand encode H10320 max"              "$CLIENTBIN -c 'wiegand encode -w H10320 --cn 99999999 --new'" "New PACS\\.{9} 0x 03CCCCCCCCA0"; then break; fi
      if ! CheckExecute "wiegand decode H10320 max"              "$CLIENTBIN -c 'wiegand decode --new 03CCCCCCCCA0'" "\[H10320 +\] HID H10320 37-bit BCD +CN: 99999999  parity \( ok \)"; then break; fi
      if ! CheckExecute "wiegand encode H10320 12345678"         "$CLIENTBIN -c 'wiegand encode -w H10320 --cn 12345678 --new'" "New PACS\\.{9} 0x 03891A2B3C60"; then break; fi
      if ! CheckExecute "wiegand decode H10320 12345678"         "$CLIENTBIN -c 'wiegand decode --new 03891A2B3C60'" "\[H10320 +\] HID H10320 37-bit BCD +CN: 12345678  parity \( ok \)"; then break; fi
      if ! CheckExecute "wiegand encode HGen37 max"              "$CLIENTBIN -c 'wiegand encode -w HGen37 --cn 4294967295 --new'" "New PACS\\.{9} 0x 032FFFFFFFF8"; then break; fi
      if ! CheckExecute "wiegand decode HGen37 max"              "$CLIENTBIN -c 'wiegand decode --new 032FFFFFFFF8'" "\[HGen37 +\] HID Generic 37-bit +CN: 4294967295  parity \( ok \)"; then break; fi
      if ! CheckExecute "wiegand encode HGen37 parity"           "$CLIENTBIN -c 'wiegand encode -w HGen37 --cn 512 --new'" "New PACS\\.{9} 0x 030000002008"; then break; fi
      if ! CheckExecute "wiegand decode HGen37 parity"           "$CLIENTBIN -c 'wiegand decode --new 030000002008'" "\[HGen37 +\] HID Generic 37-bit +CN: 512  parity \( ok \)"; then break; fi
      if ! CheckExecute "wiegand encode BQT38 max"               "$CLIENTBIN -c 'wiegand encode -w BQT38 --fc 8191 --cn 524287 --issue 15 --new'" "New PACS\\.{9} 0x 027FFFFFFFFC"; then break; fi
      if ! CheckExecute "wiegand decode BQT38 max"               "$CLIENTBIN -c 'wiegand decode --new 027FFFFFFFFC'" "\[BQT38 +\] BQT 38-bit +FC: 8191  CN: 524287  Issue: 15  parity \( ok \)"; then break; fi
      if ! CheckExecute "wiegand encode ISCS max"                "$CLIENTBIN -c 'wiegand encode -w ISCS --fc 1023 --cn 4194303 --oem 15 --new'" "New PACS\\.{9} 0x 027FFFFFFFFC"; then break; fi
      if ! CheckExecute "wiegand decode ISCS max"                "$CLIENTBIN -c 'wiegand decode --new 027FFFFFFFFC'" "\[ISCS +\] ISCS 38-bit +FC: 1023  CN: 4194303  OEM: 15  parity \( ok \)"; then break; fi
      if ! CheckExecute "wiegand encode ISCS over max"           "$CLIENTBIN -c 'wiegand encode -w ISCS --fc 1 --cn 4194304' 2>&1" "could not be encoded in the selected format"; then break; fi
      if ! CheckExecute "wiegand encode PW39 max"                "$CLIENTBIN -c 'wiegand encode -w PW39 --fc 131071 --cn 1048575 --new'" "New PACS\\.{9} 0x 017FFFFFFFFC"; then break; fi
      if ! CheckExecute "wiegand decode PW39 max"                "$CLIENTBIN -c 'wiegand decode --new 017FFFFFFFFC'" "\[PW39 +\] Pyramid 39-bit wiegand format +FC: 131071  CN: 1048575  parity \( ok \)"; then break; fi
      if ! CheckExecute "wiegand encode Casi40 max"              "$CLIENTBIN -c 'wiegand encode -w Casi40 --cn 274877906943 --new'" "New PACS\\.{9} 0x 007FFFFFFFFE"; then break; fi
      if ! CheckExecute "wiegand decode Casi40 max"              "$CLIENTBIN -c 'wiegand decode --new 007FFFFFFFFE'" "\[Casi40 +\] Casi-Rusco 40-bit +CN: 274877906943"; then break; fi
      if ! CheckExecute "wiegand encode Casi40 over max"         "$CLIENTBIN -c 'wiegand encode -w Casi40 --cn 274877906944' 2>&1" "could not be encoded in the selected format"; then break; fi
      if ! CheckExecute "wiegand encode BC40 max"                "$CLIENTBIN -c 'wiegand encode -w BC40 --fc 4095 --cn 524287 --oem 127 --new'" "New PACS\\.{9} 0x 00FFFFFFFFFC"; then break; fi
      if ! CheckExecute "wiegand decode BC40 max"                "$CLIENTBIN -c 'wiegand decode --new 00FFFFFFFFFC'" "\[BC40 +\] Bundy TimeClock 40-bit +FC: 4095  CN: 524287  OEM: 127  parity \( ok \)"; then break; fi
      if ! CheckExecute "wiegand encode BC40 over max"           "$CLIENTBIN -c 'wiegand encode -w BC40 --fc 1 --cn 524288' 2>&1" "could not be encoded in the selected format"; then break; fi
      if ! CheckExecute "wiegand decode raw"              "$CLIENTBIN -c 'wiegand decode --raw 2006F623AE'" "FC: 123  CN: 4567  parity \( ok \)"; then break; fi
      if ! CheckExecute "wiegand decode bin over 96-bit"    "PAT=\$(printf '01%.0s' {1..49}); $CLIENTBIN -c \"wiegand decode --bin \$PAT\" 2>&1" "Binary decode supports up to 96 Wiegand bits"; then break; fi
      if ! CheckExecute "wiegand decode new"              "$CLIENTBIN -c 'wiegand decode --new 06BD88EB80'" "FC: 123  CN: 4567  parity \( ok \)"; then break; fi
      if ! CheckExecute "wiegand decode new no padded bin"  "if ! $CLIENTBIN -c 'wiegand decode --new 06BD88EB80' 2>&1 | grep -q 'padded bin'; then echo OK; fi" "OK"; then break; fi
      if ! CheckExecute "wiegand decode new 96-bit"       "$CLIENTBIN -c 'wiegand decode --new 00555555555555555555555555'" "hex\\.{14} 555555555555555555555555"; then break; fi
      if ! CheckExecute "wiegand decode new 48-bit"       "$CLIENTBIN -c 'wiegand decode --new 0000A4550148AB'" "C1k48s.*FC: 42069  CN: 42069  parity \( ok \)"; then break; fi
      if ! CheckExecute "wiegand Verkada40 encode test 1" "$CLIENTBIN -c 'wiegand encode -w Verkada40 --fc 50 --cn 1001'" "86400007D3"; then break; fi
      if ! CheckExecute "wiegand Verkada40 decode test 1" "$CLIENTBIN -c 'wiegand decode --raw 86400007D3'" "Verkada40.*FC: 50  CN: 1001  parity \( ok \)"; then break; fi
      if ! CheckExecute "wiegand Verkada40 encode test 2" "$CLIENTBIN -c 'wiegand encode -w Verkada40 --fc 50 --cn 1004'" "86400007D9"; then break; fi
      if ! CheckExecute "wiegand Verkada40 decode test 2" "$CLIENTBIN -c 'wiegand decode --raw 86400007D9'" "Verkada40.*FC: 50  CN: 1004  parity \( ok \)"; then break; fi
      if ! CheckExecute "wiegand Verkada40 encode test 3" "$CLIENTBIN -c 'wiegand encode -w Verkada40 --fc 81 --cn 5008'" "8A20002721"; then break; fi
      if ! CheckExecute "wiegand Verkada40 decode test 3" "$CLIENTBIN -c 'wiegand decode --raw 8A20002721'" "Verkada40.*FC: 81  CN: 5008  parity \( ok \)"; then break; fi
      if ! CheckExecute "wiegand N10002 encode"          "$CLIENTBIN -c 'wiegand encode -w N10002 --fc 123 --cn 4567 --pre'" "2400F623AE"; then break; fi
      if ! CheckExecute "wiegand N10002 decode"          "$CLIENTBIN -c 'wiegand decode --raw 2400F623AE'" "\[N10002 +\].*FC: 123  CN: 4567  parity \( ok \)"; then break; fi
      if ! CheckExecute "wiegand IR56 encode roundtrip"   "$CLIENTBIN -c 'wiegand encode -w IR56 --fc 123 --cn 123 --pre'" "9E000000100007B0000007B"; then break; fi
      if ! CheckExecute "wiegand IR56 decode roundtrip"   "$CLIENTBIN -c 'wiegand decode --raw 9E000000100007B0000007B'" "IR56.*FC: 123  CN: 123"; then break; fi
      if ! CheckExecute "wiegand C1k48s encode roundtrip" "$CLIENTBIN -c 'wiegand encode -w C1k48s --fc 1234 --cn 567890 --pre'" "9E0000000014004D21154A5"; then break; fi
      if ! CheckExecute "wiegand C1k48s decode roundtrip" "$CLIENTBIN -c 'wiegand decode --raw 9E0000000014004D21154A5'" "C1k48s.*FC: 1234  CN: 567890"; then break; fi
      if ! CheckExecute "wiegand C37 encode"             "$CLIENTBIN -c 'wiegand encode -w C37 --fc 123 --cn 45678 --new'" "New PACS\\.{9} 0x 03A807BB26E0"; then break; fi
      if ! CheckExecute "wiegand C37 decode"             "$CLIENTBIN -c 'wiegand decode --new 03A807BB26E0'" "\[C37 +\] Cansec C37 37-bit +FC: 123  CN: 45678  OEM: 40  parity \( ok \)"; then break; fi
      if ! CheckExecute "wiegand C37 bad oem"            "$CLIENTBIN -c 'wiegand encode -w C37 --oem 41 --fc 123 --cn 45678' 2>&1" "could not be encoded in the selected format"; then break; fi
      if ! CheckExecute "wiegand WN55 encode"            "$CLIENTBIN -c 'wiegand encode -w WN55 --fc 100 --cn 1234 --new'" "New PACS\\.{9} 0x 0180019000001348"; then break; fi
      if ! CheckExecute "wiegand WN55 decode"            "$CLIENTBIN -c 'wiegand decode --new 0180019000001348'" "\[WN55 +\] WatchNET 55-bit +FC: 100  CN: 1234  parity \( ok \)"; then break; fi
      if ! CheckExecute "wiegand WN55 over max"          "$CLIENTBIN -c 'wiegand encode -w WN55 --fc 2097152 --cn 1' 2>&1" "could not be encoded in the selected format"; then break; fi
      if ! CheckExecute "wiegand downgrade selftest"      "$CLIENTBIN -c 'wiegand downgrade --selftest'" "Tests \( ok \)"; then break; fi
      if ! CheckExecute "wiegand downgrade prox"          "$CLIENTBIN -c 'wiegand downgrade --new 068F80A8C0 --dg prox'" "lf hid clone -w H10301 --fc 31 --cn 337"; then break; fi
      if ! CheckExecute "wiegand downgrade sr needs sio"  "$CLIENTBIN -c 'wiegand downgrade --new 068F80A8C0 --dg sr'" "iCLASS SR needs a SIO"; then break; fi

      echo -e "\n${C_BLUE}Testing LF:${C_NC}"
      if ! CheckExecute "lf hitag2 test"             "$CLIENTBIN -c 'lf hitag test'" "Tests \( ok"; then break; fi
      if ! CheckExecute "lf hitag ta help"           "$CLIENTBIN -c 'lf hitag ta -h'" "Test recorded authentications"; then break; fi
      if ! CheckExecute "lf hitag pro selftest"      "$CLIENTBIN -c 'lf hitag pro selftest'" "Tests \( ok"; then break; fi
      if ! CheckExecute "lf hitag pro bmw selftest"  "$CLIENTBIN -c 'lf hitag pro view --selftest'" "BMW key selftest \( ok"; then break; fi
      if ! CheckExecute "lf hitag pro view bmw a"    "$CLIENTBIN -c 'lf hitag pro view -f traces/lf_htpro_bmw_a.bin'" "VIN\.+ WBATEST0000000001"; then break; fi
      if ! CheckExecute "lf hitag pro view bmw b"    "$CLIENTBIN -c 'lf hitag pro view -f traces/lf_htpro_bmw_b.bin'" "BMW key data \(segment 6 block 1\)"; then break; fi
      if ! CheckExecute "lf hitag aes selftest"      "$CLIENTBIN -c 'lf hitag aes selftest'" "Tests \( ok"; then break; fi
      if ! CheckExecute "lf hitag ht3 selftest"      "$CLIENTBIN -c 'lf hitag ht3 selftest'" "Tests \( ok"; then break; fi
      if ! CheckExecute "lf paxton net2 decode"      "$CLIENTBIN -c 'lf paxton decode -d 3904211CAC3F0006'" "Paxton Net2.... 74222750 \( iso card"; then break; fi
      if ! CheckExecute "lf paxton switch2 user"     "$CLIENTBIN -c 'lf paxton decode -d 84030140B5B229D83A2018400C201084'" "Switch2 id..... 93700006"; then break; fi
      if ! CheckExecute "lf paxton switch2 shadow"   "$CLIENTBIN -c 'lf paxton decode -d 84030140B5B229D83E6018400C202084'" "Paxton Switch2. 00102066 \( shadow, green"; then break; fi
      if ! CheckExecute "lf paxton silent operation" "$CLIENTBIN -c 'lf paxton decode -d 84030810AE441204ADAB084008610084'" "Paxton Switch2. 00100459 \( function 0, green"; then break; fi
      if ! CheckExecute "lf paxton backlight dimmer" "$CLIENTBIN -c 'lf paxton decode -d 840309C0B06A7A883CF2784009216084'" "Paxton Switch2. 00103061 \( function 6, green"; then break; fi
      if ! CheckExecute "lf paxton net2 99999999"    "$CLIENTBIN -c 'lf paxton decode -d CE739CE4CE7F0006'" "Paxton Net2.... 99999999 \( iso card"; then break; fi
      if ! CheckExecute "lf paxton net2 99999998"    "$CLIENTBIN -c 'lf paxton decode -d CE739CE4CA3F0006'" "Paxton Net2.... 99999998 \( iso card"; then break; fi
      if ! CheckExecute "lf paxton net2 99999997"    "$CLIENTBIN -c 'lf paxton decode -d CE739CE4C9FF0006'" "Paxton Net2.... 99999997 \( iso card"; then break; fi
      if ! CheckExecute "lf paxton net2 99999996"    "$CLIENTBIN -c 'lf paxton decode -d CE739CE4CDBF0006'" "Paxton Net2.... 99999996 \( iso card"; then break; fi
      if ! CheckExecute "lf paxton view net2"        "$CLIENTBIN -c 'lf paxton view -f traces/lf_ht2_crypto.bin'" "Paxton Net2.... 69278870 \( iso card"; then break; fi
      if ! CheckExecute "lf paxton view switch2"     "$CLIENTBIN -c 'lf paxton view -f traces/paxton/lf_ht2_paxton_switch2_user_1_102066.bin'" "Switch2 id..... 93700006"; then break; fi
      if ! CheckExecute "lf paxton wire keypad"     "$CLIENTBIN -c 'lf paxton decode -b 0000000000110100011100001101010111011111110010000000000'" "Keypad......... 05"; then break; fi
      if ! CheckExecute "lf paxton wire net2"        "$CLIENTBIN -c 'lf paxton decode -b 000000000011010011011001101000111000001000010111000000111111100110000000000'" "Paxton Net2.... 69278870"; then break; fi
      if ! CheckExecute "lf paxton wire long range"  "$CLIENTBIN -c 'lf paxton decode -b 000000000011010100000010010101010000100000100111000010010110001111000000001011010111011111110100000000000'" "Paxton Net2.... 14522474"; then break; fi
      if ! CheckExecute "lf paxton wire switch2 user" "$CLIENTBIN -c 'lf paxton decode -b 0000000000110100000100001100000000101000010000110100010101101100101000011010010010011000100100010000000010000110000000010000110000001001011000001000010000100001000010000100001000010000100001000010000111111011100000000000'" "Switch2 id..... 36920028"; then break; fi
      if ! CheckExecute "lf paxton wire switch2 shadow" "$CLIENTBIN -c 'lf paxton decode -b 0000000000110100000100001100000000101000010000110100010101101100101000011010010010011100110100010000000010000110000000010000101000001001011000001000010000100001000010000100001000010000100001000010000111111001110000000000'" "Paxton Switch2. 00102268 \( shadow, red"; then break; fi
      if ! CheckExecute "lf cotag demod test 1/7"    "$CLIENTBIN -c 'data load -f traces/lf_cotag_220_8331.pm3; lf cotag demod -c 272 -v'" \
                                                                     "data hex:     0    0    0    0    0    0    0    0    0    0    0    0    0    1    0    5    8    2    4    E    0    0    0    0    8    0    2    3    D    F    7    7"; then break; fi
      if ! CheckExecute "lf cotag demod test 2/7"    "$CLIENTBIN -c 'data load -f traces/cotag/lf_cotag_passive_02402447_700000.pm3; lf cotag demod -v'" \
                                                                     "data hex:     0    0    0    0    0    0    0    0    0    0    0    0    0    1    0    5    8    2    4    E    0    0    0    0    8    0    2    4    A    8    8    F"; then break; fi
      if ! CheckExecute "lf cotag demod test 3/7"    "$CLIENTBIN -c 'data load -f traces/cotag/lf_cotag_passive_bewator_01576814_700000.pm3; lf cotag demod -v'" \
                                                                     "data hex:     0    0    0    0    0    0    0    0    0    0    0    0    0    0    0    7    C    B    B    7    0    0    0    0    8    0    1    8    0    F    6    E"; then break; fi
      if ! CheckExecute "lf cotag demod test 4/7"    "$CLIENTBIN -c 'data load -f traces/cotag/lf_cotag_active_00001577_700000.pm3; lf cotag demod -v'" \
                                                                     "data hex:     0    0    0    0    0    0    0    0    0    0    0    0    0    0    0    2    8    2    7    B    0    4    8    E    0    0    0    0    0    6    2    9"; then break; fi
      if ! CheckExecute "lf cotag demod test 5/7"    "$CLIENTBIN -c 'data load -f traces/cotag/lf_cotag_active_00385816_700000.pm3; lf cotag demod'" "Card number 385816  \\( 0x05E318 \\)"; then break; fi
      if ! CheckExecute "lf cotag demod test 6/7"    "$CLIENTBIN -c 'data load -f traces/cotag/lf_cotag_passive_02402442_700000.pm3; lf cotag demod'" "Card number 2402442  \\( 0x24A88A \\)"; then break; fi
      if ! CheckExecute "lf cotag demod test 7/7"    "$CLIENTBIN -c 'data load -f traces/cotag/lf_cotag_passive_bewator_01576807_700000.pm3; lf cotag demod'" "Card number 1576807  \\( 0x180F67 \\)"; then break; fi
      if ! CheckExecute "lf cotag demod low quality test 1/2" "$CLIENTBIN -c 'data load -f traces/cotag/test/lf_cotag_active_1557_spikes.pm3; lf cotag demod'" "Card number 1557  \\( 0x000615 \\)"; then break; fi
      if ! CheckExecute "lf cotag demod low quality test 2/2" "$CLIENTBIN -c 'data load -f traces/cotag/test/lf_cotag_passive_2369189_low_values_noise.pm3; lf cotag demod'" "Card number 2369189  \\( 0x2426A5 \\)"; then break; fi
      if ! CheckExecute "lf cotag search active"     "$CLIENTBIN -c 'data load -f traces/cotag/lf_cotag_active_00001577_700000.pm3; lf search -1'" "Valid COTAG ID found"; then break; fi
      if ! CheckExecute "lf cotag search passive"    "$CLIENTBIN -c 'data load -f traces/cotag/lf_cotag_passive_02402442_700000.pm3; lf search -1'" "Valid COTAG ID found"; then break; fi
      if ! CheckExecute "lf cotag reader 3361 no tag"  "$CLIENTBIN -c 'data load -f traces/cotag/lf_cotag_reader_3361_act_seq.pm3; lf cotag demod -v'" "COTAG demod failed"; then break; fi
      if ! CheckExecute "lf cotag reader HD500 no tag" "$CLIENTBIN -c 'data load -f traces/cotag/lf_cotag_reader_HD500_act_seq.pm3; lf cotag demod -v'" "COTAG demod failed"; then break; fi
      if ! CheckExecute "lf cotag reader TWN4 no tag"  "$CLIENTBIN -c 'data load -f traces/cotag/lf_cotag_reader_twn4_act_seq.pm3; lf cotag demod -v'" "COTAG demod failed"; then break; fi
      if ! CheckExecute "lf cotag reader search"     "$CLIENTBIN -c 'data load -f traces/cotag/lf_cotag_reader_twn4_act_seq.pm3; lf search -1'" "No known 125/134 kHz tags found"; then break; fi
      if ! CheckExecute "lf AVID test"               "$CLIENTBIN -c 'data load -f traces/lf_AVID_046794110.pm3;lf search -1'" "AVID ID found"; then break; fi
      if ! CheckExecute "lf avid sim help"           "$CLIENTBIN -c 'lf avid sim -h'" "lf avid sim --id 046794110"; then break; fi
      if ! CheckExecute "lf AWID test"               "$CLIENTBIN -c 'data load -f traces/lf_AWID-15-259.pm3;lf search -1'" "AWID ID found"; then break; fi
      if ! CheckExecute "lf EM410x test"             "$CLIENTBIN -c 'data load -f traces/lf_EM4102-1.pm3;lf search -1'" "EM410x ID found"; then break; fi
      if ! CheckExecute "lf EM4x05 test"             "$CLIENTBIN -c 'data load -f traces/lf_EM4x05.pm3;lf search -1'" "FDX-B ID found"; then break; fi
      if ! CheckExecute "lf EM4x70 calc test"        "$CLIENTBIN -c 'lf em 4x70 calc --key F32AA98CF5BE4ADFA6D3480B --rnd 45F54ADA252AAC'" "FRN: 4866BB70  GRN: 9BD180"; then break; fi
      if ! CheckExecute "lf EM4x70 recover test 1/3" "$CLIENTBIN -c 'lf em 4x70 recover --key 022A028C02BE --rnd 7D5167003571F8 --frn 982DBCC0 --grn 36C0E0'" "022a028c02be000102030405"; then break; fi
      if ! CheckExecute "lf EM4x70 recover test 2/3" "$CLIENTBIN -c 'lf em 4x70 recover --key 022A028C02BE --rnd 7D5167003571F8 --frn 982DBCC0 --grn 36C0E0'" "022a028c02be366866191b60"; then break; fi
      if ! CheckExecute "lf EM4x70 recover test 3/3" "$CLIENTBIN -c 'lf em 4x70 recover --key 022A028C02BE --rnd 7D5167003571F8 --frn 982DBCC0 --grn 36C0E0'" "022a028c02bef1e352c2718d"; then break; fi
      if ! CheckExecute "lf FDX-A FECAVA test"       "$CLIENTBIN -c 'data load -f traces/lf_EM4305_fdxa_destron.pm3;lf search -1'" "FDX-A FECAVA Destron ID found"; then break; fi
      if ! CheckExecute "lf destron sim help"        "$CLIENTBIN -c 'lf destron sim -h'" "lf destron sim --uid 1A2B3C4D5E"; then break; fi
      if ! CheckExecute "lf FDX-B test"              "$CLIENTBIN -c 'data load -f traces/lf_HomeAgain1600.pm3;lf search -1'" "FDX-B ID found"; then break; fi
      if ! CheckExecute "lf FDX/BioThermo test"      "$CLIENTBIN -c 'data load -f traces/lf_FDXB_Bio-Thermo.pm3; lf fdxb demod'" "95.20 F / 35.11 C"; then break; fi
      if ! CheckExecute "lf GPROXII test"            "$CLIENTBIN -c 'data load -f traces/lf_GProx_36_30_14489.pm3; lf search -1'" "Guardall G-Prox II ID found"; then break; fi
      if ! CheckExecute "lf HID Prox test"           "$CLIENTBIN -c 'data load -f traces/lf_HID-proxCardII-05512-11432784-1.pm3;lf search -1'" "HID Prox ID found"; then break; fi
      if ! CheckExecute "lf IDTECK test"             "$CLIENTBIN -c 'data load -f traces/lf_IDTECK_4944544BAC40E069.pm3; lf search -1'" "Idteck ID found"; then break; fi
      if ! CheckExecute "lf IDTECK test 2"           "$CLIENTBIN -c 'data load -f traces/lf_IDTECK_4944544BAC40E069.pm3; lf idteck demod'" \
                                                              "Card ID 6938688 \( 0x69E040 \) Raw: 4944544BAC40E069"; then break; fi
      if ! CheckExecute "lf IDTECK raw test"         "$CLIENTBIN -c 'lf idteck demod --raw 4944544B351FBE4B'" \
                                                              "Card ID 4963871 \( 0x4BBE1F \) Raw: 4944544B351FBE4B"; then break; fi
      if ! CheckExecute "lf IDTECK reject test"      "if ! $CLIENTBIN -c 'lf idteck demod --raw DEADBEEFDEADBEEF' 2>&1 | grep -q 'IDTECK Tag Found'; then echo OK; fi" "OK"; then break; fi
      if ! CheckExecute "lf IDTECK no wiegand test"  "if ! $CLIENTBIN -c 'lf idteck demod --raw 4944544B351FBE4B' 2>&1 | grep -q 'H10301'; then echo OK; fi" "OK"; then break; fi
      if ! CheckExecute "lf INDALA test"             "$CLIENTBIN -c 'data load -f traces/lf_Indala-504278295.pm3;lf search -1'" "Indala ID found"; then break; fi
      if ! CheckExecute "lf INDALA weak test"        "$CLIENTBIN -c 'data load -f traces/lf_Indala-a00000008f49d2a1-weak.pm3;lf search -1'" "Raw: a00000008f49d2a1"; then break; fi
      if ! CheckExecute "lf INDALA weak test 2"      "$CLIENTBIN -c 'data load -f traces/lf_Indala-a00000008f49d2a1-weak.pm3; lf indala demod'" \
                                                              "Indala \( len 64 \)  Raw: a00000008f49d2a1"; then break; fi
      if ! CheckExecute "lf PSK reject test"         "$CLIENTBIN -c 'data load -f traces/lf_NRZ_RF64_fc2-ripple_synthetic.pm3;lf search -1'" "No known 125/134 kHz tags found"; then break; fi
      if ! CheckExecute "lf KERI test"               "$CLIENTBIN -c 'data load -f traces/lf_Keri.pm3;lf search -1'" "Pyramid ID found"; then break; fi
      if ! CheckExecute "lf NEXWATCH test"           "$CLIENTBIN -c 'data load -f traces/lf_NEXWATCH_Quadrakey-521512301.pm3;lf search -1 '" "NexWatch ID found"; then break; fi
      if ! CheckExecute "lf NEXWATCH raw id test"    "$CLIENTBIN -c 'data load -f traces/lf_NEXWATCH_Quadrakey-521512301.pm3; lf nexwatch demod'" "NexWatch raw id : 0x213c9f8f"; then break; fi
      if ! CheckExecute "lf NEXWATCH raw id test 2"  "$CLIENTBIN -c 'data load -f traces/lf_NEXWATCH_Nexkey_74755342.pm3; lf nexwatch demod'" "NexWatch raw id : 0x24643f12"; then break; fi
      if ! CheckExecute "lf SECURAKEY test"          "$CLIENTBIN -c 'data load -f traces/lf_NEXWATCH_Securakey-64169.pm3;lf search -1 '" "Securakey ID found"; then break; fi
      if ! CheckExecute "lf PAC test"                "$CLIENTBIN -c 'data load -f traces/lf_PAC-8E4C058E.pm3;lf search -1'" "PAC/Stanley ID found"; then break; fi
      if ! CheckExecute "lf PARADOX test"            "$CLIENTBIN -c 'data load -f traces/lf_Paradox-96_40426-APJN08.pm3;lf search -1'" "Paradox ID found"; then break; fi
      if ! CheckExecute "lf VIKING test"             "$CLIENTBIN -c 'data load -f traces/lf_Transit999-best.pm3;lf search -1'" "Viking ID found"; then break; fi
      if ! CheckExecute "lf VISA2000 test"           "$CLIENTBIN -c 'data load -f traces/lf_VISA2000.pm3;lf search -1'" "Visa2000 ID found"; then break; fi

      if ! CheckExecute "lf T55 awid 26 test"               "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_awid_26.pm3; lf search -1'" "AWID ID found"; then break; fi
      if ! CheckExecute "lf T55 awid 26 test 2"             "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_awid_26.pm3; lf awid demod'" \
                                                                     "AWID - len: 26 FC: 224 Card: 1337 - Wiegand: 3c00a73"; then break; fi
      if ! CheckExecute "lf T55 awid 50 test"               "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_awid_50.pm3; lf search -1'" "AWID ID found"; then break; fi
      if ! CheckExecute "lf T55 awid 50 test 2"             "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_awid_50.pm3; lf awid demod'" \
                                                                     "AWID - len: 50 FC: 2001 Card: 13371337 - Wiegand: 20fa201980f92, Raw: 0128b12eb1811d7117e22111"; then break; fi
      if ! CheckExecute "lf T55 em410x test"                "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_em410x.pm3; lf search -1'" "EM410x ID found"; then break; fi
      if ! CheckExecute "lf T55 em410x test 2"              "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_em410x.pm3; lf em 410x demod'" \
                                                                     "EM 410x ID 0F0368568B"; then break; fi
      if ! CheckExecute "lf T55 fdxb_animal test"           "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_fdxb_animal.pm3; lf search -1'" "FDX-B ID found"; then break; fi
      if ! CheckExecute "lf T55 fdxb_animal test 2"         "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_fdxb_animal.pm3; lf fdxb demod'" \
                                                                     "Animal code......... 999 000000112233"; then break; fi
      if ! CheckExecute "lf T55 fdxb_extended test"         "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_fdxb_extended.pm3; lf search -1'" "FDX-B ID found"; then break; fi
      if ! CheckExecute "lf T55 fdxb_extended test 2"       "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_fdxb_extended.pm3; lf fdxb demod'" \
                                                                     "temperature... 95.20 F / 35.11 C"; then break; fi
      if ! CheckExecute "lf T55 gallagher test"             "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_gallagher.pm3; lf search -1'" "GALLAGHER ID found"; then break; fi
      if ! CheckExecute "lf T55 gallagher test 2"           "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_gallagher.pm3; lf gallagher demod'" \
                                                                     "GALLAGHER - Region: 1 Facility: 16640 Card No.: 201 Issue Level: 1"; then break; fi
      if ! CheckExecute "lf T55 gproxii test"               "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_gproxii.pm3; lf search -1'" "Guardall G-Prox II ID found"; then break; fi
      if ! CheckExecute "lf T55 gproxii test 2"             "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_gproxii.pm3; lf gproxii demod'" \
                                                                     "G-Prox-II - Len: 26 FC: 123 Card: 11223 xor: 102, Raw: f98c7038c63356c7ac26398c"; then break; fi
      if ! CheckExecute "lf T55 hid test"                   "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_hid.pm3; lf search -1'" "HID Prox ID found"; then break; fi
      if ! CheckExecute "lf T55 hid test 2"                 "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_hid.pm3; lf hid demod'" \
                                                                     "FC: 118  CN: 1603"; then break; fi
      if ! CheckExecute "lf T55 hid_48 test"                "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_hid_48.pm3; lf search -1'" "HID Prox ID found"; then break; fi
      if ! CheckExecute "lf T55 hid_48 test 2"              "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_hid_48.pm3; lf hid demod'" \
                                                                     "HID Corporate 1000 48-bit"; then break; fi
      if ! CheckExecute "lf T55 indala_hedem test"          "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_indala_hedem.pm3; lf search -1'" "Indala ID found"; then break; fi
      if ! CheckExecute "lf T55 indala_hedem test 2"        "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_indala_hedem.pm3; lf indala demod'" "Heden-2L...... 888"; then break; fi
      if ! CheckExecute "lf T55 indala test"                "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_indala.pm3; lf search -1'" "Indala ID found"; then break; fi
      if ! CheckExecute "lf T55 indala test 2"              "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_indala.pm3; lf indala demod'" \
                                                                     "Fmt 26 FC: 123 Card: 1337 Parity: 11"; then break; fi
      if ! CheckExecute "lf T55 indala_224 test"            "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_indala_224.pm3; lf search -1'" "Indala ID found"; then break; fi
      if ! CheckExecute "lf T55 indala_224 test 2"          "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_indala_224.pm3; lf indala demod'" \
                                                                     "Indala \( len 224 \)  Raw: 80000001b23523a6c2e31eba3cbee4afb3c6ad1fcf649393928c14e5"; then break; fi
      if ! CheckExecute "lf T55 io test"                    "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_io.pm3; lf search -1'" "IO Prox ID found"; then break; fi
      if ! CheckExecute "lf T55 io test 2"                  "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_io.pm3; lf io demod'" \
                                                                     "IO Prox - XSF\(01\)01:01337, Raw: 007840603059cf3f \( ok \)"; then break; fi
      if ! CheckExecute "lf T55 jablotron test"             "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_jablotron.pm3; lf search -1'" "Jablotron ID found"; then break; fi
      if ! CheckExecute "lf T55 jablotron test 2"           "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_jablotron.pm3; lf jablotron demod'" \
                                                                     "Printed: 1410-00-0011-2233"; then break; fi
      if ! CheckExecute "lf T55 keri test"                  "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_keri.pm3; lf search -1'" "KERI ID found"; then break; fi
      if ! CheckExecute "lf T55 keri test 2"                "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_keri.pm3; lf keri demod'" \
                                                                     "KERI - Internal ID: 112233, Raw: E00000008001B669"; then break; fi
      if ! CheckExecute "lf T55 keri_internalid test"       "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_keri_internalid.pm3; lf search -1'" "KERI ID found"; then break; fi
      if ! CheckExecute "lf T55 keri_internalid test 2"     "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_keri_internalid.pm3; lf keri demod'" \
                                                                     "KERI - Internal ID: 12345, Raw: E000000080003039"; then break; fi
      if ! CheckExecute "lf T55 keri_msid test"             "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_keri_msid.pm3; lf search -1'" "KERI ID found"; then break; fi
      if ! CheckExecute "lf T55 keri_msid test 2"           "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_keri_msid.pm3; lf keri demod'" \
                                                                     "Descrambled MS - FC: 6 Card: 12345"; then break; fi
      if ! CheckExecute "lf keri sim help example"          "$CLIENTBIN -c 'lf keri sim -h'" "lf keri sim --id 112233"; then break; fi
#      if ! CheckExecute "lf T55 motorola test"              "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_motorola.pm3; lf search -1'" "Indala ID found"; then break; fi
      if ! CheckExecute "lf T55 motorola test 2"             "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_motorola.pm3; lf motorola demod'" \
                                                                     "Motorola - fmt: 26 FC: 258 Card: 2, Raw: A0000000A0002021"; then break; fi
      if ! CheckExecute "lf T55 nedap test"                 "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_nedap.pm3; lf search -1'" "NEDAP ID found"; then break; fi
      if ! CheckExecute "lf T55 nedap test 2"               "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_nedap.pm3; lf nedap demod'" \
                                                                     "NEDAP \( 64b \) - ID: 12345 subtype: 1 customer code: 291 / 0x123 Raw: FF82246508209953"; then break; fi
      if ! CheckExecute "lf T55 nedap sniff test"           "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_nedap.pm3; lf nedap sniff -1'" "id:12345"; then break; fi
      if ! CheckExecute "lf T55 nexwatch test"              "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_nexwatch.pm3; lf search -1'" "NexWatch ID found"; then break; fi
      if ! CheckExecute "lf T55 nexwatch test 2"            "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_nexwatch.pm3; lf nexwatch demod'" \
                                                                     "Raw : 5600000000213C9F8F150C00"; then break; fi
      if ! CheckExecute "lf T55 nexwatch_nexkey test"       "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_nexwatch_nexkey.pm3; lf search -1'" "NexWatch ID found"; then break; fi
      if ! CheckExecute "lf T55 nexwatch_nexkey test 2"     "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_nexwatch_nexkey.pm3; lf nexwatch demod'" \
                                                                     "88bit id : 521512301 \( 0x1f15a56d \)"; then break; fi
      if ! CheckExecute "lf T55 nexwatch_quadrakey test"    "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_nexwatch_quadrakey.pm3; lf search -1'" "NexWatch ID found"; then break; fi
      if ! CheckExecute "lf T55 nexwatch_quadrakey test 2"  "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_nexwatch_quadrakey.pm3; lf nexwatch demod'" \
                                                                     "88bit id : 521512301 \( 0x1f15a56d \)"; then break; fi
      if ! CheckExecute "lf T55 noralsy test"               "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_noralsy.pm3; lf search -1'" "Noralsy ID found"; then break; fi
      if ! CheckExecute "lf T55 noralsy test 2"             "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_noralsy.pm3; lf noralsy demod'" \
                                                                     "Noralsy - Card: 112233, Year: 2000, Raw: BB0214FF0110002233070000"; then break; fi
      if ! CheckExecute "lf T55 pac test"                   "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_pac.pm3; lf search -1'" "PAC/Stanley ID found"; then break; fi
      if ! CheckExecute "lf T55 pac test 2"                 "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_pac.pm3; lf pac demod'" \
                                                                     "PAC/Stanley - Card: CD4F5552, Raw: FF2049906D8511C593155B56D5B2649F"; then break; fi
      if ! CheckExecute "lf T55 paradox test"               "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_paradox.pm3; lf search -1'" "Paradox ID found"; then break; fi
      if ! CheckExecute "lf T55 paradox test 2"             "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_paradox.pm3; lf paradox demod'" \
                                                                     "Paradox - ID: 004209dea FC: 96 Card: 40426, Checksum: b2 \\( ok \\), Raw: 0f55555695596a6a9999a59a"; then break; fi
      # trimmed inside the only frame that has a preamble
      if ! CheckExecute "lf T55 paradox cut frame"          "$CLIENTBIN -c 'data setdebugmode -1; data load -f traces/lf_ATA5577_paradox.pm3; data rtrim -i 6000; lf paradox demod'" "Paradox frame is cut off"; then break; fi
      if ! CheckExecute "lf T55 presco test"                "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_presco.pm3; lf search -1'" "Presco ID found"; then break; fi
      if ! CheckExecute "lf T55 presco test 2"              "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_presco.pm3; lf presco demod'" \
                                                                     "Presco Site code: 30 User code: 8665 Full code: 1E8021D9 Raw: 10D0000000000000000000001E8021D9"; then break; fi
      if ! CheckExecute "lf T55 pyramid test"               "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_pyramid.pm3; lf search -1'" "Pyramid ID found"; then break; fi
      if ! CheckExecute "lf T55 pyramid test 2"             "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_pyramid.pm3; lf pyramid demod'" \
                                                                     "Pyramid - len: 26, FC: 123 Card: 11223 - Wiegand: 2f657ae, Raw: 00010101010101010101016eb35e5da4"; then break; fi
      if ! CheckExecute "lf T55 securakey test"             "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_securakey.pm3; lf search -1'" "Securakey ID found"; then break; fi
      if ! CheckExecute "lf T55 securakey test 2"           "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_securakey.pm3; lf securakey demod'" \
                                                                     "Securakey - len: 26 FC: 0x35 Card: 64169, Raw: 7FCB400001ADEA5344300000"; then break; fi
      if ! CheckExecute "lf T55 viking test"                "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_viking.pm3; lf search -1'" "Viking ID found"; then break; fi
      if ! CheckExecute "lf T55 viking test 2"              "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_viking.pm3; lf viking demod'" \
                                                                     "Viking - Card 0001A337, Raw: F200000001A337CF"; then break; fi
      if ! CheckExecute "lf T55 visa2000 test"              "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_visa2000.pm3; lf search -1'" "Visa2000 ID found"; then break; fi
      if ! CheckExecute "lf T55 visa2000 test 2"            "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_visa2000.pm3; lf visa2000 demod'" \
                                                                     "Visa2000 - Card 112233, Raw: 564953320001B66900000183"; then break; fi
      if ! CheckExecute "lf watchnet raw test"              "$CLIENTBIN -c 'lf watchnet demod --raw 1fe2be111128811111118d88'" \
                                                                     "WatchNET - len: 55 FC: 100 CN: 1234 - Wiegand: 4000c8000009a4 parity \( ok \)"; then break; fi
      if ! CheckExecute "lf watchnet reject test"           "$CLIENTBIN -c 'lf watchnet demod --raw 000000000000000000000000' 2>&1" "Invalid WatchNET raw data"; then break; fi
      if ! CheckExecute "lf ict 24x raw test"               "$CLIENTBIN -c 'lf ict demod --raw f656595a5a6566696a9596999aa5a6a9aa5556595a65666900000000'" \
                                                                     "ICT - Type: ICT 24X, Decoded \( 94 bits \): 11233456789abcdef0123456"; then break; fi
      if ! CheckExecute "lf ict gt081 raw test"             "$CLIENTBIN -c 'lf ict demod --raw f5565996999699969996999699969996999696600000000000000000'" \
                                                                     "ICT - Type: ICT GT 081, Decoded \( 78 bits \): 0129a9a9a9a9a9a9a994"; then break; fi
      if ! CheckExecute "lf ict reject test"                "$CLIENTBIN -c 'lf ict demod --raw 00000000000000000000000000000000000000000000000000000000' 2>&1" \
                                                                     "Invalid LF ICT preamble/postamble"; then break; fi
      if ! CheckExecute "lf keri nxt raw test"              "$CLIENTBIN -c 'lf keri demod --raw 0001010101010101123456789ABCDEF0'" \
                                                                     "KERI NXT - Raw: 0001010101010101123456789ABCDEF0"; then break; fi
      if ! CheckExecute "lf keri nxt pyramid reject"        "$CLIENTBIN -c 'lf keri demod --raw 00010101010101010101016eb35e5da4' 2>&1" \
                                                                     "Invalid KERI NXT raw data"; then break; fi
      if ! CheckExecute "lf securakey short raw test"       "$CLIENTBIN -c 'lf securakey demod --raw 7fc000000065cc92'" \
                                                                     "Securakey Short - CN: 1697426, Raw: 7FC000000065CC92"; then break; fi
      if ! CheckExecute "lf securakey short reject"         "$CLIENTBIN -c 'lf securakey demod --raw 7fc000000465cc92' 2>&1" \
                                                                     "Invalid Securakey Short raw data"; then break; fi
      if ! CheckExecute "lf indala 40010 raw test"          "$CLIENTBIN -c 'lf indala demod --raw a0000000f4cbdd01'" \
                                                                     "Keyscan 40010\. FC: 123 CN: 45678"; then break; fi
      if ! CheckExecute "lf indala 40010 fc0 test"          "$CLIENTBIN -c 'lf indala demod --raw a000000024c1d400'" \
                                                                     "Keyscan 40010\. FC: 0 CN: 45678"; then break; fi
      if ! CheckExecute "lf awid cansec37 raw test"         "$CLIENTBIN -c 'lf awid demod --raw 012274811ebdd47781111111'" \
                                                                     "Farpointe/Cansec 37-bit - FC: 123 CN: 45678"; then break; fi
      if ! CheckExecute "lf awid hcc40 raw test"            "$CLIENTBIN -c 'lf awid demod --raw 01241b444727114d88111111'" \
                                                                     "Farpointe HCC40 - ID without parity: 2a499602d2"; then break; fi
      if ! CheckExecute "lf awid rbh50 raw test"            "$CLIENTBIN -c 'lf awid demod --raw 0128817e41111111711e2811'" \
                                                                     "RBH - CN: 12345"; then break; fi
      if ! CheckExecute "lf gproxii 40 raw test"            "$CLIENTBIN -c 'lf gproxii demod --raw fac2b20c2b081af101ae43d8'" \
                                                                     "G-Prox-II - Len: 40 FC: 123 Card: 555666777 xor: 141"; then break; fi
      if ! CheckExecute "lf pyramid 35 raw test"            "$CLIENTBIN -c 'lf pyramid demod --raw 00010101010101010102017c802649c4'" \
                                                                     "Pyramid - len: 35, FC: 1000 Card: 1234 - Wiegand: 007d009a4"; then break; fi
      if ! CheckExecute "lf pyramid anytime fitness raw"    "$CLIENTBIN -c 'lf pyramid demod --raw 0001c10101013b0410519b6de6317ffe'" \
                                                                     "Pyramid - len: 90, Anytime Fitness, ID: 44D6DCCC3F"; then break; fi
      if ! CheckExecute "lf pyramid bad crc reject"         "$CLIENTBIN -c 'lf pyramid demod --raw 00010101010101010102017c802649c5' 2>&1" \
                                                                     "Invalid Pyramid raw data"; then break; fi
      if ! CheckExecute "lf io ssf raw test"                "$CLIENTBIN -c 'lf io demod --raw 007840603059cf3f'" \
                                                                     "IO Prox SSF - 0101:01337"; then break; fi
      if ! CheckExecute "lf em410x cdvi pattern"            "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_em410x.pm3; lf em 410x demod'" \
                                                                     "Pattern CDVI +: FC: 104 CN: 22155"; then break; fi
      if ! CheckExecute "lf em410x eyeongate pattern"       "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_em410x.pm3; lf em 410x demod'" \
                                                                     "Pattern EYEonGATE +: 0006837899"; then break; fi
      if ! CheckExecute "lf t55xx cfg securakey short"      "$CLIENTBIN -c 'lf t55xx info -c 000C8040'" "SecuraKey Short"; then break; fi
      if ! CheckExecute "lf t55xx cfg watchnet"             "$CLIENTBIN -c 'lf t55xx info -c 00107060'" "WatchNET"; then break; fi
      if ! CheckExecute "lf t55xx cfg keri nxt"             "$CLIENTBIN -c 'lf t55xx info -c 00107080'" "Keri NXT"; then break; fi
      if ! CheckExecute "lf t55xx cfg ict"                  "$CLIENTBIN -c 'lf t55xx info -c 001070E0'" "Config block match\\.\\.\\. ICT"; then break; fi

      if ! CheckExecute "lf T55 p1detect test"              "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_page1_trace.pm3; lf t55xx p1detect -1'" "T55xx chip found"; then break; fi
      if ! CheckExecute "lf T55 p1detect reject hitag s"    "if ! $CLIENTBIN -c 'data load -f traces/lf_hitag_s_page1.pm3; lf t55xx p1detect -1' 2>&1 | grep -q 'T55xx chip found'; then echo OK; fi" "OK"; then break; fi

# block 0 reads saved after 'lf t55xx detect --r0'. info -1 decodes block 0 with the config detect found
      if ! CheckExecute "lf T55 detect ask rf32"            "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_blk0_ask_rf32.pm3; lf t55xx detect -1; lf t55xx info -1'" "000880E0 - "; then break; fi
      if ! CheckExecute "lf T55 detect ask rf32 st"         "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_blk0_ask_rf32_st.pm3; lf t55xx detect -1; lf t55xx info -1'" "000880E8 - "; then break; fi
      if ! CheckExecute "lf T55 detect fsk2a rf50"          "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_blk0_fsk2a_rf50.pm3; lf t55xx detect -1; lf t55xx info -1'" "001070E0 - "; then break; fi
      if ! CheckExecute "lf T55 detect fsk2a rf50 st"       "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_blk0_fsk2a_rf50_st.pm3; lf t55xx detect -1; lf t55xx info -1'" "001070E8 - "; then break; fi
      if ! CheckExecute "lf T55 detect noralsy clone st"    "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_blk0_noralsy_st.pm3; lf t55xx detect -1; lf t55xx info -1'" "00088068 - "; then break; fi
      # the capture starts in the last few waves of a bit. The block must decode without an extra bit in front
      if ! CheckExecute "lf T55 fsk2a first run"            "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_page1_blk1_fsk2a_rf50.pm3; data rawdemod --fs -c 50 -i --hi 10 --lo 8'" "11100000001110010000000011010000"; then break; fi
      # a T5577 written with master key 1
      if ! CheckExecute "lf T55 detect fsk2a key 1"         "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_blk0_fsk2a_rf50_key1.pm3; lf t55xx detect -1; lf t55xx info -1'" "101070E0 - "; then break; fi
      # Q5 tags broadcasting data blocks, not block 0. A word in them with a key other than 0, 6 or 9 must not pass as block 0
      if ! CheckExecute "lf T55 detect q5 fsk2 stream"      "$CLIENTBIN -c 'data load -f traces/lf_Q5_mod-fsk2.pm3; lf t55xx detect -1'" "Could not detect modulation"; then break; fi
      if ! CheckExecute "lf T55 detect q5 psk1 stream"      "$CLIENTBIN -c 'data load -f traces/lf_Q5_mod-psk1-64-8.pm3; lf t55xx detect -1'" "Could not detect modulation"; then break; fi
      # the Seq. terminator line detect prints. Ask hits take it from DetectST, fsk hits from a copy of block 0 33 to 36 bits away
      if ! CheckExecute "lf T55 detect ask st flag no"      "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_blk0_ask_rf32.pm3; lf t55xx detect -1'" "Seq\. terminator\.\.\. No"; then break; fi
      if ! CheckExecute "lf T55 detect ask st flag yes"     "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_blk0_ask_rf32_st.pm3; lf t55xx detect -1'" "Seq\. terminator\.\.\. Yes"; then break; fi
      if ! CheckExecute "lf T55 detect fsk st flag no"      "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_blk0_fsk2a_rf50.pm3; lf t55xx detect -1'" "Seq\. terminator\.\.\. No"; then break; fi
      if ! CheckExecute "lf T55 detect fsk st flag yes"     "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_blk0_fsk2a_rf50_st.pm3; lf t55xx detect -1'" "Seq\. terminator\.\.\. Yes"; then break; fi
      # short fsk st captures. At 5100 samples the copy sits before the word detect picks.
      # 3050 samples from sample 2000 leave no room on either side, and lengths from 2800 to 3350 give the same answer
      if ! CheckExecute "lf T55 detect fsk st flag behind"  "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_blk0_fsk2a_rf50_st.pm3; data rtrim -i 5100; lf t55xx detect -1'" "Seq\. terminator\.\.\. Yes"; then break; fi
      if ! CheckExecute "lf T55 detect fsk st flag no room" "$CLIENTBIN -c 'data load -f traces/lf_ATA5577_blk0_fsk2a_rf50_st.pm3; data ltrim -i 2000; data rtrim -i 3050; lf t55xx detect -1'" "Seq\. terminator\.\.\. Yes"; then break; fi

      echo -e "\n${C_BLUE}Testing HF:${C_NC}"
      if ! CheckExecute "hf mf offline text"               "$CLIENTBIN -c 'hf mf'" "content from tag dump file"; then break; fi
      if ! CheckExecute "hf ictel offline text"            "$CLIENTBIN -c 'hf ictel'" "List ISO-14443A timeslot history"; then break; fi
      if ! CheckExecute "hf protectimus offline text"      "$CLIENTBIN -c 'hf protectimus'" "List ISO-14443A history"; then break; fi
      if ! CheckExecute slow retry ignore "hf mf hardnested long test"  "$CLIENTBIN -c 'hf mf hardnested -t --tk 000000000000'" "found:"; then break; fi
      if ! CheckExecute slow "hf iclass loclass long test" "$CLIENTBIN -c 'hf iclass loclass --long'" "verified \( ok \)"; then break; fi
      if ! CheckExecute slow "emv long test"               "$CLIENTBIN -c 'emv test -l'" "Tests \( ok"; then break; fi
      if ! CheckExecute "hf iclass lookup test"            "$CLIENTBIN -c 'hf iclass lookup --csn 9655a400f8ff12e0 --epurse f0ffffffffffffff --macs 0000000089cb984b -f $DICPATH/iclass_default_keys.dic'" \
                                                                "valid key AEA684A6DAB23278"; then break; fi
      if ! CheckExecute "hf iclass loclass test"         "$CLIENTBIN -c 'hf iclass loclass --test'" "Key diversification \( ok \)"; then break; fi
      if ! CheckExecute "emv test"                       "$CLIENTBIN -c 'emv test'" "Tests \( ok"; then break; fi
      if ! CheckExecute "hf cipurse test"                "$CLIENTBIN -c 'hf cipurse test'" "Tests \( ok"; then break; fi
      if ! CheckExecute "hf mfdes test"                  "$CLIENTBIN -c 'hf mfdes test'"   "Tests \( ok"; then break; fi
      if ! CheckExecute "hf gst test"                    "$CLIENTBIN -c 'hf gst test'"     "Tests \( ok"; then break; fi
      if ! CheckExecute "hf saflok test"                 "$CLIENTBIN -c 'hf saflok test'"  "Tests \( ok"; then break; fi
      if ! CheckExecute "hf gallagher test"              "$CLIENTBIN -c 'hf gallagher test'" "Tests \( ok"; then break; fi
      if ! CheckExecute "mad test"                       "$CLIENTBIN -c 'mad test'"        "Tests \( ok"; then break; fi
      if ! CheckExecute "hf waveshare load"              "$CLIENTBIN -c 'hf waveshare load -m 6 -f tools/lena.bmp -s dither.bmp' && echo '34ff55fe7257876acf30dae00eb0e439 dither.bmp' | md5sum -c -" "dither.bmp: OK"; then break; fi
      if ! CheckExecute "hf goodisplay load"             "$CLIENTBIN -c 'hf goodisplay load -m 2 -f tools/lena.bmp -s gd_dither.bmp' && echo '3738750a8ce7f89913c7af012acfc1fa gd_dither.bmp' | md5sum -c -" "gd_dither.bmp: OK"; then break; fi
    fi
  echo -e "\n------------------------------------------------------------"
  echo -e "Tests [ ${C_GREEN}OK${C_NC} ] ${C_OK}\n"
  exit 0
done
echo -e "\n------------------------------------------------------------"
echo -e "\nTests [ ${C_RED}FAIL${C_NC} ] ${C_FAIL}\n"
exit 1
