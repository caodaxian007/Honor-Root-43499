# 荣耀Ghostlock提权工具 · FNE-AN00 通用壳

面向 **荣耀 70（FNE-AN00）/ MagicOS 8 / 内核 5.4.295** 的 `.frp` 通用提权包体系。
git 仓库只含核心源码、校验工具、文档与已签名成品 APK；**完整 `.frp` 提权包通过 Release 附件提供**。

> **仅供自有设备安全研究**。自 2026-11-28 起，Release 附件 `FNE-AN00-5.4.295.frp` 提供完整物料
> （`e` / `kernelsu.ko` / `ksud` / 内核符号表 / `fne_local.sh` / `chain_hook.sh` 等），仅适配
> **FNE-AN00 的 `5.4.295-qgki-g0fb2656b2b50` 内核**；包内三处门控会把它锁定到该内核，换内核须整包重做。
> 本仓库不提供针对未授权设备的使用方法；使用者需自行确认行为符合所在地法律法规与设备厂商条款。
> 该附件一经公开即可能被第三方缓存、镜像或留存，删除附件亦无法收回，请自行评估后再下载使用。

## 这是什么

早期版本把 9 个 native 资产直接打进 APK；v2.9 起 **内置 `FNE-AN00-5.4.295` 完整物料包**（`assets/` 内 9.1MB `.frp`，启动自动走完整校验链就位，装完即可一键提权），同时仍接受任意完整 `.frp` 包导入覆盖（手动导入优先，不被内置包顶掉）。由 PC 端 `frp_tool.py` 与 App 端 `Frp.java` 共用同一套校验规则——**内置包与外部包走同一条校验链，不因「内置」跳过任何检查**。
App 校验导入的完整包后，可走 **Shizuku 通道一键执行**：自动释放 10 项物料到中转目录 →
搬运到 `/data/local/tmp/ksu_fne/` → 跑 `fne_local.sh`，输出逐行回显（对齐老 APP 体验，
无需再手动点「释放物料」）。不想授权 Shizuku 时也可只生成 adb 命令手动执行。

| 文件 | 作用 |
|---|---|
| `frp_tool.py` | PC 端 `.frp` 构建 / 校验 / 查看 / 解包（可独立运行，无外部依赖） |
| `app/src/com/fne/universal/Frp.java` | App 端校验、导入、释放（与 PC 端规则逐字对齐） |
| `app/src/com/fne/universal/ShizukuHelper.java` | Shizuku 通道桥接（检测 / 授权 / shell 执行） |
| `app/src/com/fne/universal/MainActivity.java` | 通用壳 UI |
| `docs/包格式规范.md` | `.frp` v1 包格式契约 |
| `通用提权包制作教程_5.4系.md` | 5.4 系内核包制作教程 |
| `Bug体检报告*.md` | 八轮 bug 实证与修复记录（累计 95 处） |
| `app/FNERoot-通用壳-v29.apk` | 已签名成品，v1/v2/v3 全签，versionCode 29 / `2.9-builtin`（内置 5.4.295 物料包，md5 `e0666b39…`，约 9.4MB） |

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
导入完整包」；之后点 **「一键提权（Shizuku 自动执行）」** 即自动完成释放、搬运、执行三步。
手动退路仍是「释放物料 → 复制搬运 / 执行命令」走 adb。**只能整包导入**，界面不提供单换 `e` / `sh`
的入口；详见《通用提权包制作教程_5.4系.md》§7。内核必须是 `5.4.295-qgki-g0fb2656b2b50`。

## 不包含什么

git 仓库**不含** `payload/` 散件（`e` / `kernelsu.ko` / `ksud` / 符号表 / 两个 sh 等）、
签名私钥、构建脚本、偏移素材、回归实证脚本、旧版归档与历史中间产物。这些 **APP 制作相关材料**
仍保留在私有仓库，不对外分发；完整物料只以**整包 `.frp` 形式**随 Release 发布。

七轮 bug 检验中用于双端交叉的回归脚本（`simulate/bugcheck_v*.py`，Java SE 真跑 App 侧
校验器）依赖本机构建环境与私有物料，同样保留在私有仓；本仓的七份报告已完整记录
用例设计、修前实测、修复与复验结论，可独立阅读。第七轮为 v2.8 Shizuku 回归专项，
实证「授权监听重复注册 / 提权流无重入锁 / stdout-stderr 顺序读死锁 / 一键未自动释放物料」等 9 项。

## 尚未闭环

- 成品 APK 的真机安装 / UI / 授权跳转仍需在荣耀 70 上自行验证；本项目未提供 Android Runtime 实机验证环境。
- v2.9 内置包自动就位 + 一键提权链（自动释放 / 搬运 / 执行 / 日志回显）只有静态与 Java SE 实证，真机未验证。
- 本 README 关于「Release 提供完整 `.frp` 物料包 / v2.9 内置物料成品 / Shizuku 一键」的描述是 11-28 拍板后的
  **提前改写**；线上公开仓 Release 目前仍是 `v2.7-universal`（仅零物料 v27 壳）。源码、成品与
  物料包 Release 的推送待新 PAT 到位后一次完成，公开不可逆，最后一刻仍可撤。
- `.frp` 目前**无数字签名**：现有校验只防误配、损坏、散件与畸形输入，不防「构造一份满足全部内置规则的全新自洽包」。
- 内核提权、KASLR、KernelSU late-load 等仅做过静态 / 用户态验证。

## 校验链复现

```sh
python3 frp_tool.py verify <你的包>.frp --json
python3 frp_tool.py build  <素材目录>  <输出包>.frp
python3 frp_tool.py inspect <你的包>.frp
```

`frp_tool.py` 为单文件、仅依赖 Python 标准库，可直接运行。App 侧规则见
`app/src/com/fne/universal/Frp.java`，两端逐字对齐；两端差异与收敛结论见七份 Bug 体检报告。

---

## 许可证

本仓库**原创源码、脚本、打包配置与文档**采用 [AGPL-3.0](LICENSE)（GNU Affero General Public License v3.0）授权：允许自由使用、修改与分发；若分发衍生作品或通过网络向用户提供修改后的程序交互，须同样以 AGPL-3.0 公开完整对应源码。

- **第三方物料除外**：仓库内来自上游或社区的 ELF、`.frp`、`.ko`、APK、固件镜像、偏移表及上游代码片段，版权归各自原作者，仍遵循其原许可证，**不受本仓库 AGPL 授权覆盖**。
- **不追溯**：本次变更自本提交起生效，此前已发布的版本仍按发布时的许可证有效。
- **合规边界**：仅限自有设备的授权安全研究；开源许可证不构成对任何用途合法性的保证，使用后果自负。
