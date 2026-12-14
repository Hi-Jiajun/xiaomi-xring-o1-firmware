# SPDX-License-Identifier: Apache-2.0 OR MIT
# Top-level Makefile for xiaomi-xring-o1-firmware (F-1 cirrus-csdsp + F-2 vdsp-xrp + F-3 isp-overlay)

PYTHON ?= python3 -B
OUT_DIR ?= .build_tmp/out

.PHONY: all host test hygiene hygiene-selftest publish-selftest verify verify-f1 verify-f2 verify-f3 clean

all: host

host:
	$(MAKE) -C cirrus-csdsp host
	$(MAKE) -C vdsp-xrp host
	$(MAKE) -C isp-overlay host

test: host
	$(MAKE) -C cirrus-csdsp test
	$(MAKE) -C vdsp-xrp test
	$(MAKE) -C isp-overlay test

hygiene:
	$(PYTHON) scripts/check_repo_hygiene.py --root . --check-dco

hygiene-selftest:
	$(PYTHON) scripts/check_repo_hygiene.py --root . --check-dco --self-test --work-dir .build_tmp

publish-selftest:
	$(PYTHON) scripts/publish_staging.py --self-test --work-dir .build_tmp
	$(PYTHON) scripts/test_isp_publish_manifest.py --work-dir .build_tmp
	$(PYTHON) scripts/test_l3_workdir_sentinel.py --root . --work-dir .build_tmp
	$(PYTHON) scripts/test_round_manifest_isolation.py --work-dir .build_tmp

verify-f1: hygiene-selftest publish-selftest
	$(PYTHON) cirrus-csdsp/scripts/build_and_verify_csdsp.py --out-dir $(OUT_DIR)/f1

verify-f2: hygiene-selftest publish-selftest
	$(PYTHON) vdsp-xrp/scripts/build_and_verify_vdsp_xrp.py --out-dir $(OUT_DIR)/f2

verify-f3: hygiene-selftest publish-selftest
	$(PYTHON) isp-overlay/scripts/build_and_verify_isp_ovl.py --out-dir $(OUT_DIR)/f3

verify: verify-f1 verify-f2 verify-f3

clean:
	$(MAKE) -C cirrus-csdsp clean
	$(MAKE) -C vdsp-xrp clean
	$(MAKE) -C isp-overlay clean
