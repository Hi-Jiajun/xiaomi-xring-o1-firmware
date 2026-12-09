[English](VDSP-XRP-PLUGIN-PROTOCOL.md) | **简体中文**

# XRING O1 VDSP (Xtensa) XRP Plugin & 8x8 Tile 3D LUT Protocol Specification（VDSP XRP 插件与 3D LUT 协议规范）

> 本文档为 `Hi-Jiajun/xiaomi-xring-o1-firmware` 仓库中 [`VDSP-XRP-PLUGIN-PROTOCOL.md`](VDSP-XRP-PLUGIN-PROTOCOL.md) 的独立中文伴生文档。
> 为确保跨语言术语、寄存器位域、ABI 结构体与验证命令完全一致，具体字节偏移、命令行参数与规范原文以英文主文档 [`VDSP-XRP-PLUGIN-PROTOCOL.md`](VDSP-XRP-PLUGIN-PROTOCOL.md) 为准。

## 主要章节索引

- `1. Coexistence Principle: Stock Base Firmware + Open Pluggable Algorithms`
- `2. `hpc_xrp_hw_boot` Power, Reset, and SMMU Safety Boundary [VERIFIED: XRING OSS Kernel]`
- `3. VDSP 32-Bit IOVA Address Map & Forbidden Regions [VERIFIED: XRING OSS Kernel]`
- `4. XRP Command Queue & Mailbox Wire Contract [VERIFIED: XRING OSS Kernel]`
- `5. VDSP Loadable Plugin ELF & Independent Package Format`
- `6. 8x8 Tile `64x64x64` Square 3D LUT & `.cube` Interchange Specification`

## 合规与许可说明

- 仓库内所有源码与文档遵循仓库根目录声明的开源许可证及 DCO 1.1（`Signed-off-by`）提交流程。
- 严禁提交闭源二进制、设备隐私标识或宿主机绝对路径。
