[English](ISP-OVERLAY-AND-R82-BOOT.md) | **简体中文**

# XRING O1 ISP Additive Overlay (`XISO`) & Isolated Dual Cortex-R82 Boot Specification（ISP 叠加层与 Cortex-R82 研究桩规范）

> 本文档为 `Hi-Jiajun/xiaomi-xring-o1-firmware` 仓库中 [`ISP-OVERLAY-AND-R82-BOOT.md`](ISP-OVERLAY-AND-R82-BOOT.md) 的独立中文伴生文档。
> 为确保跨语言术语、寄存器位域、ABI 结构体与验证命令完全一致，具体字节偏移、命令行参数与规范原文以英文主文档 [`ISP-OVERLAY-AND-R82-BOOT.md`](ISP-OVERLAY-AND-R82-BOOT.md) 为准。

## 主要章节索引

- `1. Coexistence Principle: Preserve Stock Base + Layer Open Customization`
- `2. Independent `"XISO"` v1 Overlay Package Specification [INDEPENDENT]`
- `3. Isolated Dual Cortex-R82 `XRISP_NORMAL_BOOT` Research Specification`

## 合规与许可说明

- 仓库内所有源码与文档遵循仓库根目录声明的开源许可证及 DCO 1.1（`Signed-off-by`）提交流程。
- 严禁提交闭源二进制、设备隐私标识或宿主机绝对路径。
