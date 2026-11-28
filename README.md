# 荣耀Ghostlock提权工具 · FNE-AN00 通用壳

面向 **荣耀 70（FNE-AN00）/ MagicOS 8 / 内核 5.4.295** 的 `.frp` 通用提权包体系。
git 仓库只含核心源码、校验工具、文档与已签名成品 APK；**完整 `.frp` 提权包通过 Release 附件提供**。

> **仅供自有设备安全研究**。自 2026-11-28 起，Release 附件 `FNE-AN00-5.4.295.frp` 提供完整物料
> （`e` / `kernelsu.ko` / `ksud` / 内核符号表 / `fne_local.sh` / `chain_hook.sh` 等），仅适配
> **FNE-AN00 的 `5.4.295-qgki-g0fb2656b2b50` 内核**；包内三处门控会把它锁定到该内核，换内核须整包重做。
> 本仓库不提供针对未授权设备的使用方法；使用者需自行确认行为符合所在地法律法规与设备厂商条款。
> 该附件一经公开即可能被第三方缓存、镜像或留存，删除附件亦无法收回，请自行评估后再下载使用。

## 这是什么

早期版本把 9 个 native 资产直接打进 APK；现在的通用壳 **零内置物料**，只接受一份完整的
`.frp` 包导入，由 PC 端 `frp_tool.py` 与 App 端 `Frp.java` 共用同一套校验规则。
App **不代跑提权脚本**，只负责校验、释放并生成搬运命令。

| 文件 | 作用 |
|---|---|
| `frp_tool.py` | PC 端 `.frp` 构建 / 校验 / 查看 / 解包（可独立运行，无外部依赖） |
| `app/src/com/fne/universal/Frp.java` | App 端校验、导入、释放（与 PC 端规则逐字对齐） |
| `app/src/com/fne/universal/MainActivity.java` | 通用壳 UI |
| `docs/包格式规范.md` | `.frp` v1 包格式契约 |
| `通用提权包制作教程_5.4系.md` | 5.4 系内核包制作教程 |
| `Bug体检报告*.md` | 六轮 bug 实证与修复记录（累计 84 处） |
| `app/FNERoot-通用壳-v27.apk` | 已签名成品，v1/v2/v3 全签，versionCode 27 |

## 主推成品

- 应用名：**荣耀Ghostlock提权工具**
- 包名：`com.edge.Jinglian.fneroot`（沿用旧版，可覆盖安装）
- 图标：FNE-AN00 老版启动图标
- 证书 SHA-256：`90f74ef2…f957`

## 导入包（Release 附件）

完整提权包 `FNE-AN00-5.4.295.frp`（9,148,269 B，md5 `83023f6ceb8111a287d4ead4f14cc6e8`）
在本仓库 **Releases** 提供，格式为 `fne-rootpkg v1`，含 10 项物料 + 11 条 5.4 内核偏移，
`frp_tool.py verify` 实测 **0 项不通过**。

导入方式：把包放到手机 `/sdcard/Download/`（或 `fne_packages/`），App 内「扫描包 → 点选 →
导入完整包 → 释放物料 → 复制搬运命令」。**只能整包导入**，界面不提供单换 `e` / `sh` 的入口；
详见《通用提权包制作教程_5.4系.md》§7。内核必须是 `5.4.295-qgki-g0fb2656b2b50`。

## 不包含什么

git 仓库**不含** `payload/` 散件（`e` / `kernelsu.ko` / `ksud` / 符号表 / 两个 sh 等）、
签名私钥、构建脚本、偏移素材、回归实证脚本、旧版归档与历史中间产物。这些 **APP 制作相关材料**
仍保留在私有仓库，不对外分发；完整物料只以**整包 `.frp` 形式**随 Release 发布。

六轮 bug 检验中用于双端交叉的回归脚本（`simulate/bugcheck_v*.py`，Java SE 真跑 App 侧
校验器）依赖本机构建环境与私有物料，同样保留在私有仓；本仓的六份报告已完整记录
用例设计、修前实测、修复与复验结论，可独立阅读。

## 尚未闭环

- 成品 APK 的真机安装 / UI / 授权跳转仍需在荣耀 70 上自行验证；本项目未提供 Android Runtime 实机验证环境。
- `.frp` 目前**无数字签名**：现有校验只防误配、损坏、散件与畸形输入，不防「构造一份满足全部内置规则的全新自洽包」。
- 内核提权、KASLR、KernelSU late-load 等仅做过静态 / 用户态验证。

## 校验链复现

```sh
python3 frp_tool.py verify <你的包>.frp --json
python3 frp_tool.py build  <素材目录>  <输出包>.frp
python3 frp_tool.py inspect <你的包>.frp
```

`frp_tool.py` 为单文件、仅依赖 Python 标准库，可直接运行。App 侧规则见
`app/src/com/fne/universal/Frp.java`，两端逐字对齐；两端差异与收敛结论见六份 Bug 体检报告。
