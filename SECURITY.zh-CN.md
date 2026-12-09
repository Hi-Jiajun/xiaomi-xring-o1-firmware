[English](SECURITY.md) | **简体中文**

# Security and Hardware Safety Policy（安全响应与披露政策）

> 本文档为 `Hi-Jiajun/xiaomi-xring-o1-firmware` 仓库中 [`SECURITY.md`](SECURITY.md) 的独立中文伴生文档。
> 为确保跨语言术语、寄存器位域、ABI 结构体与验证命令完全一致，具体字节偏移、命令行参数与规范原文以英文主文档 [`SECURITY.md`](SECURITY.md) 为准。

## 主要章节索引

- `Physical Hardware Protection Guarantees`
- `Parser and File I/O Security Policy`
- `Out-of-Scope Firmware (Tier 4-5 Hard Wall)`
- `Reporting a Vulnerability`

## 合规与许可说明

- 仓库内所有源码与文档遵循仓库根目录声明的开源许可证及 DCO 1.1（`Signed-off-by`）提交流程。
- 严禁提交闭源二进制、设备隐私标识或宿主机绝对路径。
