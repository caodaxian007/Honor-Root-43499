# Bug 体检报告 · 第七轮

> **主题**：v2.8「Shizuku 一键提权」回归专项
> **日期**：2026-11-29
> **范围**：`MainActivity.java` / `ShizukuHelper.java` / `Frp.java` / `AndroidManifest.xml` / `build.sh` 的 v2.8 增量
> **方法**：javap 字节码实证 + 源码静态判定 + Java SE 真跑（命令契约 / 管道死锁复现）+ dex 内容核对
> **约束**：不模拟真机提权、不改 `fne_local.sh` / `e`、`.frp` `format_version` 保持 v1

## 结论速览

| 项 | 修前 | 修后 |
|---|---|---|
| A 组「源码是否已修」9 项 | **0/9 PASS** | **9/9 PASS** |
| B 组事实实证 4 项 | 4/4 PASS | 4/4 PASS |
| 命令契约 `V7Contract` | 7/7 PASS | 7/7 PASS |
| 累计发现缺陷 | 84 处（前六轮） | **93 处** |

产物 `FNERoot-通用壳-v28.apk` 重建：238399 B、md5 `6d032641f4850a6fbd436fe369756382`、
v1/v2/v3 全签、证书 `90f74ef2…f957` 不变、零内置 `assets/`。**版本号仍为 28 / `2.8-shizuku`**
（v28 尚未对外发布，直接重建覆盖，不制造新版本号）。

---

## 一、怎么验的

一把尺子跑两遍（`python3 simulate/bugcheck_v7.py 修前` / `修后`）：

- **A 组（9 项）**：直接读源码判定「修复特征是否存在」，不硬编码结论 —— 修前必须出现 FAIL、修后必须全 PASS。
- **B 组（4 项）**：固定事实实证，不随修复变化，用于坐实 bug 真实存在、修复方向正确：
  - `F1` `javap -c -p` 扒 Shizuku 官方库，确认 `PERMISSION_LISTENERS` 是 `java.util.List` 且用 `List.add`；
  - `F2` 解 dex 核对 `IShizukuService$Stub` / `IRemoteProcess$Stub` / `ShizukuProvider` 等运行时类齐全（排除「缺 Stub 导致一键必崩」）；
  - `F3` Java SE 起真实 `/bin/sh` 进程往 stderr 写约 400 KB、stdout 不写，分别用「顺序读」和「并发读」跑，3 秒超时判定；
  - `F4` Java SE 编译真实 `Frp.java`，校验搬运/执行命令同源、10 项物料覆盖、无通配符、chmod 段参数非空。

`F3` 实测结果：**顺序读 100% 超时挂死，并发读 4000 行全部排空、退出码 0**。这不是推测，是本轮最硬的一条证据。

---

## 二、九项缺陷

### B1 · 授权监听重复注册 → 提权脚本跑 N 遍（高危）

- **现象**：`ShizukuHelper` 原注释写「幂等：重复注册由 Shizuku 内部去重」，`doOneClick()` 每次未授权都 `add` 一次监听，且从不 `remove`。
- **根因**：`F1` 实证 Shizuku 13.1.5 内部是 `PERMISSION_LISTENERS:List` + `List.add(ListenerHolder)`，**不去重**。点 N 次按钮就有 N 个 holder，一次授权结果会被分发 N 次。
- **危害**：`onRequestPermissionResult` 里直接 `runPrivilegedFlow()` → 搬运 N 遍、`fne_local.sh` 跑 N 遍，直接违反「不污染累积 `fne_run.log`」的长期约束；静态 List 还持有 Activity，销毁后回调仍可能在后台启动提权。
- **修复**：全生命周期只在 `onCreate` 注册一次（先 `remove` 再 `add`），`onDestroy` 解绑；`doOneClick` 未授权时只 `requestPermission`，不再 `add`；注释改为如实的「List 不去重」说明。

### B2 · 一键流水无重入保护（高危）

- **现象**：`runPrivilegedFlow()` 直接 `new Thread().start()`，已授权状态下连点主按钮会起多个线程。
- **危害**：并发写同一 `/data/local/tmp/ksu_fne/`、并发跑提权脚本，与 B1 叠加后果更重。
- **修复**：`AtomicBoolean flowRunning` + `compareAndSet(false,true)`，重复触发直接忽略并提示；整个后台 `run()` 包 `try/finally`，**所有返回路径**（释放失败 / 搬运失败 / 正常结束 / 异常）都复位锁。

### B3 · `ShizukuHelper.run()` stdout→stderr 顺序读死锁且无超时（高危）

- **现象**：先 `while (bo.readLine() != null)` 读 stdout 到 EOF，再读 stderr；原注释假设「stderr 仅错误提示，不会撑爆管道」。
- **根因 / 证据**：`F3` 实测 —— 子进程把 stderr 写满管道缓冲（Linux 常见 16–64 KB）后阻塞在 `write`，stdout 永不 EOF，读线程永久挂起。原实现既无并发读也无任何超时，一旦命中就永远不返回。
- **修复**：stdout / stderr 各起一个线程并发排空（`ExecutorService` + `drain()` + `AutoCloseInputStream`），`waitFor()` 后对两个 `Future` 做 `READ_TIMEOUT_MS = 30s` 超时等待；超时即 `shutdownNow()` + `destroy()` 返回 -1，绝不无限挂起。

### B4 · 「一键提权」不自动释放物料（中高，流程缺口）

- **现象**：`runPrivilegedFlow()` 只做「搬运（SD_STAGE→WORKDIR）+ 执行」，但搬运的源文件来自 `Frp.release()` 写入的 `/sdcard/Download/ksu_fne/`。用户导入包后若没先手动点「📦 释放物料」，`cp` 必然找不到源文件 → 一键必失败。
- **危害**：与「一键」承诺不符，也是与老 APP（内置 assets 无条件释放）体验的实质差距。
- **修复**：流水开头先 `Frp.release(filesDir)`，把 10 项从 `active_pkg` 落到中转目录，检查 `r.ok` 并把释放日志回显，失败即中止（不搬运、不执行）。现在是 **⓪ 释放 → ① 搬运 → ② 执行** 真三步一键。

### B5 · `Frp.shell()` 同为顺序读（中）

- **现象**：App 侧辅助 shell 执行也是「先 stdout 后 stderr」，与 B3 同一个坑；`release()` 的只读探测正是通过它跑。
- **修复**：改用 `ProcessBuilder.redirectErrorStream(true)` 合并为单流排空。当前唯一调用带 `2>&1`、输出小，属于潜在风险，但一并根治。

### B6 · `log()` 无上限 append（中）

- **现象**：v2.8 把提权脚本输出逐行回显， TextView 无限 `append`，且每行 `logScroll.post(fullScroll)`。
- **危害**：长输出撑到 OOM / 卡顿。
- **修复**：`MAX_LOG_LINES = 2000`，超出调 `trimLog()` 只保留尾部 `KEEP_LOG_LINES = 1200` 行。

### B7 · `WORKDIR/e isFile()` 状态误报（中低）

- **现象**：`showShizukuStatus()` 与 `Frp.release()` 都用 `new File("/data/local/tmp/ksu_fne/e").isFile()` 判断「tmp 是否已就位」。
- **根因**：App 是 `untrusted_app` uid，无法遍历 `/data/local/tmp/ksu_fne`（`0771 shell:shell`），该判断**恒 false** —— 明明搬好了也显示「还没有物料」。
- **修复**：两处都去掉该判据，改为如实列出只读探测输出 + 明确标注「App 无权判定，以一键提权日志为准」。

### B8 · chmod 分组为空时生成非法命令（低，规则脆弱）

- **现象**：`copyCommand()` / `copyShellCommand()` 无条件拼 `chmod 755 … && chmod 644 …`。当前 ROLES 是 7×0755 + 3×0644，两组都非空所以没触发；一旦规则改成全 0755 或全 0644，就会产生 `chmod 644 ` 空参数，整条搬运链失败。
- **修复**：按 `x755.length() > 0` / `x644.length() > 0` 动态拼接；两组都空时退化为 `adb shell true`（shell 版则直接省略 chmod 段）。**正常输入下输出逐字不变**，`F4` 同源性 7/7 复验通过。

### B9 · 双层滚动冲突（低，UI）

- **现象**：`logScroll`（ScrollView）里套 `logView` 又设了 `ScrollingMovementMethod`，两层抢触摸手势，日志区可能拖不动。
- **修复**：移除 `setMovementMethod`，滚动统一交给外层 ScrollView。dex 实证 `ScrollingMovementMethod` / `setMovementMethod` 字符串均已消失。

---

## 三、另外两项发现（不计入 9 项修复）

**B10 · 公开仓工作区残留打包物料（已清理）**：`git ls-files` 的 15 项跟踪文件干净、无打包物料；但工作区有 2 个**未跟踪**文件 `app/src/build.sh`、`app/src/AndroidManifest.xml`，是上一轮同步源码时带进来的。虽未提交、线上没有，但留着是未来 `git add .` 误提交、违反「APP 打包相关不公开」终裁的隐患。本轮已删除，复核跟踪列表仍为 15 项、无 `build.sh` / `AndroidManifest` / `.jks` / `res/`。

**B11 · README 声明与线上 Release 脱节（不擅改，待 PAT）**：README 第 6 行起写「Release 附件提供完整 `.frp` 物料包」，这是 11-28 拍板后的**提前改写**；线上公开仓 Release 实际仍是 `v2.7-universal`（仅零物料 v27 壳，`expanded_assets` 只有一条 APK 下载链接）。源码、v28 成品与物料包 Release 的推送全部卡在「旧 PAT 401 失效 + 新 PAT 未到位」。改回 README 会与主人拍板相反，且物料公开不可逆，故**只在 README「尚未闭环」节如实标注**，不擅自改声明、不擅自推。

---

## 四、修前 / 修后对照（同一把尺子）

| 编号 | 组 | 检查项 | 修前 | 修后 |
|---|---|---|---|---|
| C1 | 并发 | 授权监听重复注册 + 从不移除 | FAIL | PASS |
| C2 | 并发 | `runPrivilegedFlow` 无重入保护 | FAIL | PASS |
| C3 | 流 | Shizuku 顺序读死锁 + 无超时 | FAIL | PASS |
| C4 | 流程 | 一键不自动 `release()` | FAIL | PASS |
| C5 | 流 | `Frp.shell()` 顺序读 | FAIL | PASS |
| C6 | UI | `log()` 无上限 append | FAIL | PASS |
| C7 | 状态 | `WORKDIR/e isFile()` 误报 | FAIL | PASS |
| C8 | 命令 | chmod 空分组非法命令 | FAIL | PASS |
| C9 | UI | 双层滚动冲突 | FAIL | PASS |
| F1 | 实证 | Shizuku 库 `List.add` 不去重 | PASS | PASS |
| F2 | 实证 | dex 运行时依赖类齐全 | PASS | PASS |
| F3 | 实证 | 顺序读死锁 / 并发读可解 | PASS | PASS |
| F4 | 实证 | 命令契约 `CONTRACT=7/7` | PASS | PASS |

> 脚本自身也修了一处：`V7Contract` 起初引用包私有的 `Frp.WORKDIR` 导致编译失败，改为本地字符串常量；
> `C9` 判定从「类名字符串」收紧为「是否真的调用 `.setMovementMethod(`」，避免把注释里的技术说明误判为残留。

---

## 五、产物核验

| 项 | 值 |
|---|---|
| 文件 | `/workspace/FNERoot_通用提权包/app/FNERoot-通用壳-v28.apk` |
| 大小 / md5 | 238399 B · `6d032641f4850a6fbd436fe369756382` |
| 版本 | versionCode 28 / `2.8-shizuku`（重建覆盖，未升版本） |
| 签名 | v1/v2/v3 全签，证书 SHA-256 `90f74ef2…f957` 不变（可覆盖装旧 v28） |
| classes.dex | 127100 B（原 123340 B） |
| 内置 `assets/` | **0 项**（零物料通用壳） |
| 修复特征进 dex | `flowRunning` / `READ_TIMEOUT_MS` / `trimLog` / `MAX_LOG_LINES` / `ExecutorService` / `redirectErrorStream` / `removeRequestPermissionResultListener` 全部命中 |
| 旧缺陷特征 | `ScrollingMovementMethod` / `setMovementMethod` 均消失 |
| 同步 | 3 个 java + v28 APK 已同步到 `/workspace/FNERoot-Public/` 工作区（md5 逐一比对一致）；打包脚本按 B10 边界**未**同步 |

---

## 六、边界与未闭环

1. **未改**：`fne_local.sh` / `e` 一个字节未动；`.frp` 仍 v1、无数字签名；`frp_tool.py` 未改（本轮 9 项全在 App 侧）。
2. **真机未验证**：v2.8 一键提权链（授权弹窗 / 自动释放 / 搬运 / 执行 / 日志回显）与布局修复只有静态 + Java SE 实证，需主人在荣耀 70 上装机确认。
3. **待 PAT**：README 提前改写、公开仓源码/成品、物料包 Release 三件事都卡在新 PAT；公开物料包不可逆，给 token 前仍可撤。
4. **公开仓状态**：`ahead 1` + 工作区有未提交改动（README / Frp / MainActivity / 新增 ShizukuHelper / v28 APK），均未推送。
5. **台账**：累计用户消息 102 → 103，未到 110 条，不新建第 11 篇日记。

## 附：复现命令

```sh
cd /workspace/FNERoot_通用提权包
python3 simulate/bugcheck_v7.py 修前     # A 组 0/9，B 组 4/4
python3 simulate/bugcheck_v7.py 修后     # A 组 9/9，B 组 4/4，结论「全绿」
cd app/src && bash build.sh              # 重建 v28，v1/v2/v3 全签
```
