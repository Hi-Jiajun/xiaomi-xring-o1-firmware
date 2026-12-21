[English](README.md) | **简体中文**

# XRING O1 开源固件与工具仓

[![CI 状态](https://github.com/Hi-Jiajun/xiaomi-xring-o1-firmware/actions/workflows/ci.yml/badge.svg)](https://github.com/Hi-Jiajun/xiaomi-xring-o1-firmware/actions/workflows/ci.yml) [![最新版本](https://img.shields.io/github/v/release/Hi-Jiajun/xiaomi-xring-o1-firmware?include_prereleases&label=%E7%89%88%E6%9C%AC)](https://github.com/Hi-Jiajun/xiaomi-xring-o1-firmware/releases) [![开源许可证：Apache-2.0 OR MIT](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-Apache--2.0_OR_MIT-23644C)](#5-开源许可证byof贡献与安全边界) [![官方文档站](https://img.shields.io/badge/%E6%96%87%E6%A1%A3-PaeoniaOS_%E4%B8%AD%E6%96%87%E9%97%A8%E6%88%B7-D62846)](https://paeoniaos.github.io/docs/zh/devices/xiaomi-dijun)

> **官方文档专题**：[Xiaomi 15S Pro（`dijun` / 玄戒 `XRING O1`）开源固件轨：PaeoniaOS 文档站](https://paeoniaos.github.io/docs/zh/devices/xiaomi-dijun)  
> **零原厂二进制红线**：本仓仅收纳纯文本源码、声明式预设与协议文档，严禁收纳任何 `.wmfw`/`.bin`/`.ta`/`.mbn`/`.elf` 固件文件或厂商参数转储。

面向玄戒 XRING O1 平台（覆盖小米 15S Pro 与小米平板 7 Ultra 等同芯设备）的操作系统中立、独立开源底层明文固件工具链、硬件安全校验器、协议规范文档与独立交叉构建脚本集合。

本仓采用 **`Apache-2.0 OR MIT`** 双宽松开源许可（详见 [`LICENSE-APACHE`](LICENSE-APACHE) 与 [`LICENSE-MIT`](LICENSE-MIT)）。

---

## 1. 仓库目录结构

| 路径 | 阶段状态 | 许可证 | 职责范围 |
| :--- | :---: | :---: | :--- |
| [`cirrus-csdsp/`](cirrus-csdsp/) | 现役（`F-1`） | `Apache-2.0 OR MIT` | 纯 C11 零 `libm` `libxring_csdsp` 库与 `xring-csdsp-ctl` 命令行工具：支持 `WMFW` v1/v2/v3 与 `WMDR` v1/v2 解析校验、`CS35L43` RBJ 双二阶安全调音生成与 `CS40L26A` LRA 触感波形合成 |
| [`vdsp-xrp/`](vdsp-xrp/) | 现役（`F-2`） | `Apache-2.0 OR MIT` | 纯 C11 零 `libm` `libxring_vdsp_xrp` 库、`xring-vdsp-ctl` 命令行工具与独立插件模板（`lut3d_plugin.c`、`denoise_3x3_plugin.c`）：覆盖 8x8 Tile `64x64x64` Square 3D LUT / `.cube` 互转、浮点与 Q0.16 定点三线性/四面体插值及 PSNR 审计、ELF32/ELF64 与 `"XVDP"` 安全校验、NPU RPMSG 16B 与 `"XRPM"` 防重放协议栈 |
| [`isp-overlay/`](isp-overlay/) | 现役（`F-3`） | `Apache-2.0 OR MIT` | 纯 C11 零 `libm` `libxring_isp_ovl` 库、`xring-isp-ovl-ctl` 命令行工具与隔离 `-mcpu=cortex-r82` WFI 研究占位骨架（`r82_stub/`）：覆盖 `"XISO"` v1 双完整性（CRC-32 + SHA-256）叠加包、严格 `.conf`/`.json`/`.cube` 解析、`V1_7::SetColorCube` `786,432 B` RGB24 导出、`ELFCLASS64` + `248 B` `.resource_table` 静态安全审计与零毒化 `XRISP_NORMAL_BOOT` 状态机 |
| [`docs/FIRMWARE-TIERS.zh-CN.md`](docs/FIRMWARE-TIERS.zh-CN.md) | 现役 | `Apache-2.0 OR MIT` | XRING O1 底层固件 5 级安全分层矩阵（`F-1` 至 `F-3` 路线与 Tier 4-5 红线） |
| [`docs/CIRRUS-CS-DSP-FORMAT.zh-CN.md`](docs/CIRRUS-CS-DSP-FORMAT.zh-CN.md) | 现役 | `Apache-2.0 OR MIT` | 逐字节 `WMFW`/`WMDR` 格式规范（`F-1`） |
| [`docs/VDSP-XRP-PLUGIN-PROTOCOL.zh-CN.md`](docs/VDSP-XRP-PLUGIN-PROTOCOL.zh-CN.md) | 现役 | `Apache-2.0 OR MIT` | XRING O1 VDSP（`hpc_xrp_hw_boot`）电源/解复位/SMMU 安全边界、XRP 命令队列与 IOVA 地图、`"XVDP"` 插件包及 8x8 Tile `64x64x64` 3D LUT 规范（`F-2`） |
| [`docs/NPU-RPMSG-PROTOCOL.zh-CN.md`](docs/NPU-RPMSG-PROTOCOL.zh-CN.md) | 现役 | `Apache-2.0 OR MIT` | 实证 VirtIO-RPMSG 共享内存与传输规范、16B `npu_msg_header` 报文契约及 `"XRPM"` 防重放封装（`F-2`） |
| [`docs/ISP-OVERLAY-AND-R82-BOOT.zh-CN.md`](docs/ISP-OVERLAY-AND-R82-BOOT.zh-CN.md) | 现役 | `Apache-2.0 OR MIT` | `"XISO"` v1 叠加包规范、`V1_7::SetColorCube` `786,432 B` 对接契约及双核 Cortex-R82 `XRISP_NORMAL_BOOT` / `248 B` `.resource_table` 隔离研究规范（`F-3`） |
| [`scripts/check_repo_hygiene.py`](scripts/check_repo_hygiene.py) | 现役 | `Apache-2.0 OR MIT` | 自动化仓库卫生与 DCO 门禁（`--check-dco`、100% SPDX、0 二进制、0 hex/浮点转储数组、0 宿主机路径/隐私泄露、0 `U+00B7`，内置 37 项负向变异自测） |

---

## 2. 严格边界、硬件安全与离线防回归门禁（`F-1` + `F-2` + `F-3` L1-L3）

本仓库**仅收纳纯文本源码、声明式预设配置与技术文档**：

1. **绝对 0 原厂二进制**：严禁向仓库提交任何原厂或提取的固件二进制（`.wmfw`、`.bin`、`.ta`、`.mbn`、`.elf`、`.img`、`.so`、`.ko`、`.png`），严禁收纳 DSP 指令转储或原厂私有调音/波形/商业 LUT 系数数组，即便是 Tier 1/3 纯明文零验签固件也绝不入仓。
2. **原厂固件只读保留与开源叠加共存**：主力设备只读保留原厂固件（Cirrus 喇叭保护 `.wmfw`、VDSP `{sram,srom0,dram0}.bin`、ISP `/vendor/firmware/isp_firmware` [回退 `/odm/firmware/isp_firmware`] 与 `RCam`/`MIVI`），在其上叠加开源调音配置（`F-1`）、可插拔 VDSP 开源算法插件（`F-2`，`op_id >= 0x80000000` 零命名空间冲突）与用户态影像自定义叠加包（`F-3`，`"XISO"` 与 `V1_7::SetColorCube`）。`F-3` 中的双核 Cortex-R82 占位骨架严格仅作隔离芯片研究，绝不替代主力机只读原厂拍照固件。
3. **Tier 4-5 物理死墙（0 算力红线）**：对带硬件验签或加密的平台固件（`XRING_CONT` 容器、加密 MiTEE `.ta`、生产态 `npu.img`、T800 基带、MT6639 无线、UWB、NFC 与触控固件）永久投入 0 算力、永久只读保留。详见 [`docs/FIRMWARE-TIERS.zh-CN.md`](docs/FIRMWARE-TIERS.zh-CN.md)。
4. **硬件物理安全优先**：
   - **`F-1`（`cirrus-csdsp/`）**：硬编码 **`VBST <= 64%`**（`<= 7040 mV`）升压上限、扬声器 `<= 0.0 dB` 增益上限、热保护/RMS 限幅/直流阻抗窗口，以及 LRA 振幅、占空比、单段时长、F0 谐振频窗与零直流偏移门禁。
   - **`F-2`（`vdsp-xrp/`）**：Fail-Closed ELF32/ELF64 越界/对齐/W^X/MMIO 与 VDSP IOVA 保留区拦截（封锁 `0xE9000000..0xE9FFFFFF` 及原厂 SRAM/SROM/COMM/MDR/DTS 禁区）、`"XVDP"` CRC-32 插件清单、严格 `[0.0, 1.0]` 有限值 3D LUT 校验，以及 `"XRPM"` CRC-32 + 64 槽滑动窗口防重放 RPMSG 帧保护。
   - **`F-3`（`isp-overlay/`）**：Fail-Closed `"XISO"` v1（`384 B`，CRC-32 + FIPS 180-4 SHA-256 双完整性）叠加包校验：
     - 校验有限值光学参数限幅、3x3 CCM 行和 `[0.25, 2.00]` 与行列式 `[0.10, 4.00]`、单调 `[0, 1]` 1D 色调曲线与 RFC 3629 UTF-8 水印防注入（拦截 C0/C1/BiDi 双向覆盖字符）；
     - 导出 `V1_7::SetColorCube`（`786,432 B` RGB24）；
     - 提供隔离 Cortex-R82 `ELFCLASS64` / `248 B` `.resource_table` 静态安全审计（`< 0x85C00000` `rproc-boot-da` 边界、W^X、MMIO 与 `XRING_CONT` 拦截）及零状态毒化 `XRISP_NORMAL_BOOT` 状态机。

- **L1（宿主机逻辑与内存安全）**：`cirrus-csdsp`、`vdsp-xrp` 与 `isp-overlay` 通过 5 模编译单测（`normal`、`asan_ubsan_lsan` 含 `-ftrivial-auto-var-init=pattern`、`tsan` 含 5 轮并发压测、`fortify3_clang`、`fortify3_gcc`，`F-3` 另含 20,000 轮确定性 Fuzz）及独立 `Makefile` 校验。
- **L2（三端确定性交叉构建与 ELF 审计）**：`ohos-aarch64`（musl + BTI/PAC）、`linux-aarch64` 与 `linux-x86_64`（glibc FORTIFY=3）双遍 `Clean R1 == R2`：
  - 覆盖 `.a`/`.so`（仅导出规定前缀符号）、CLI、独立插件模板、隔离 `xring_r82_research_stub.elf`（`-mcpu=cortex-r82`）与确定性示例产物；
  - 强制校验 `FULL RELRO`、`BIND_NOW`、`TEXTREL=0`、`R?WE=0`、`fchmod=0`、`chmod=0`、`emutls=0`、`obj_abort=0`、`home_path_leak=0` 与仅依赖 `libc`。
- **L3（三版 CLI 端到端与负向注入）**：静态版、动态 `.so` 版与 ASan 版 CLI 端到端验证：
  - 覆盖生成转换、`SetColorCube` `786,432 B` 导出、单字节篡改拦截与严格 `rc=2` 参数报错；
  - 校验 `NAME_MAX (255)` 原子写、FIFO/symlink 拒绝、`kernfs` 流式读、独立插件 `.so` 实跑及可选原厂文件头部只读兼容核验。

---

## 3. 快速上手（宿主机快测与完整跨架构验证）

```sh
# 1. 宿主机基础快测（零外部 OHOS SDK 依赖，与 CI 口径一致）
make hygiene-selftest
make host test

# 2. 完整 F-1 + F-2 + F-3 跨架构 L1-L3 离线验证（产物落 .build_tmp/out）
# 运行前须在本地提供 aarch64-linux-ohos sysroot、LLVM 工具链/builtins 及可写输出目录。
make verify
```

---

## 4. 相关仓库

- **官方文档站点**：[Xiaomi 15S Pro（`dijun` / 玄戒 `XRING O1`）专题文档](https://paeoniaos.github.io/docs/zh/devices/xiaomi-dijun)
- **PaeoniaOS BSP 适配消费者**：[`PaeoniaOS-Devices/xiaomi-xring-o1-bsp`](https://github.com/PaeoniaOS-Devices/xiaomi-xring-o1-bsp)（`common/audio-bt-dac/`、`common/camera-daemon/`）
- **配套开源内核与用户态驱动**：[`Hi-Jiajun/xiaomi-xring-o1-user-drivers`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-user-drivers)、[`Hi-Jiajun/xiaomi-xring-o1-kernel-modules`](https://github.com/Hi-Jiajun/xiaomi-xring-o1-kernel-modules)、[`Hi-Jiajun/xiaomi-dijun-devicetree`](https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree)

---

## 5. 开源许可证、BYOF、贡献与安全边界

- 采用 **`Apache-2.0 OR MIT`** 双宽松开源许可（详见 [`LICENSE-APACHE`](LICENSE-APACHE) 与 [`LICENSE-MIT`](LICENSE-MIT)）；许可摘要、BYOF 承诺、第三方归属核查及公共标准引用见 [`NOTICE`](NOTICE)。
- **BYOF（自备原厂固件）承诺**：本仓库不托管、不镜像、不分发任何原厂闭源固件二进制（`.wmfw`、`.bin`、`.ta`、`.mbn`、`.elf`、`.img`、`.so`、`.ko`），仅提供纯文本脚本、校验器、声明式预设与协议文档；目标设备运行所需的任何原厂底包固件均须由用户从其本人合法持有的设备中自行提取。
- **商标与非隶属声明**：本项目为独立开源工程，与小米科技（Xiaomi）、玄戒科技（XRING）、华为（Huawei）、OpenHarmony、HarmonyOS、Cirrus Logic 及联发科（MediaTek）均无官方隶属、背书或赞助关系；文中商标与硬件标识仅用于设备兼容与互操作性说明。
- 全部提交须附带 DCO 1.1 签署行（`Signed-off-by: Name <email>`），详见 [`CONTRIBUTING.zh-CN.md`](CONTRIBUTING.zh-CN.md) 与 [`CONTRIBUTING.md`](CONTRIBUTING.md)。
- 硬件保护边界缺陷或解析器安全问题请遵循 [`SECURITY.zh-CN.md`](SECURITY.zh-CN.md) 与 [`SECURITY.md`](SECURITY.md)。
