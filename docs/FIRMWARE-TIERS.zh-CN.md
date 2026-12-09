[English](FIRMWARE-TIERS.md) | **简体中文**

# XRING O1 Firmware 5-Tier Verification Matrix（玄戒 O1 五级固件安全分层边界矩阵）

> 本文档为 `Hi-Jiajun/xiaomi-xring-o1-firmware` 仓库中 [`FIRMWARE-TIERS.md`](FIRMWARE-TIERS.md) 的独立中文伴生文档。
> 为确保跨语言术语、寄存器位域、ABI 结构体与验证命令完全一致，具体字节偏移、命令行参数与规范原文以英文主文档 [`FIRMWARE-TIERS.md`](FIRMWARE-TIERS.md) 为准。

## 主要章节索引

- `Security Tier Classification`
- `Staged Track Queue (`F-1` -> `F-3`)`
- `Zero-Binary Commit Rule`

## 合规与许可说明

- 仓库内所有源码与文档遵循仓库根目录声明的开源许可证及 DCO 1.1（`Signed-off-by`）提交流程。
- 严禁提交闭源二进制、设备隐私标识或宿主机绝对路径。
