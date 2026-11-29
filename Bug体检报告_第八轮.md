# Bug 体检报告 · 第八轮（v2.9 内置包自动就位专项）

> 2026-11-29 · 范围：`MainActivity.autoInstallBuiltin()`（v2.9 新增）与 `Frp.install` 校验链的边界。
> 方法：A 组源码静态判定 8 项 + B 组 Java SE 事实实证 9 项（并发竞态真实复现、异常路径残留复现、旁路拒收）。
> 不动：`fne_local.sh` / `e` / `.frp` v1 格式（全程只读）。
> 实证脚本：`simulate/bugcheck_v8.py`（私有侧，依赖本机构建环境）。

## 背景

v2.9 把 `FNE-AN00-5.4.295` 完整物料包（9148269 B）内置进 APK 的 `assets/`，首次启动
由 `autoInstallBuiltin()` 自动写 cacheDir 后走 `Frp.install()` 校验就位。本轮专查这段
新代码的**并发安全、清理完整性、校验旁路**三类风险。

## 缺陷清单（2 处，均已修复）

| # | 缺陷 | 实证 | 后果 | 修复 |
|---|---|---|---|---|
| A1 | tmp 固定名 `builtin.frp` + `tmp.delete()` 只在 try 正常路径 | B2a：写盘中断后 cacheDir 残留 **3049423 B** 残渣 | 每次失败泄漏最多 9MB cache；无自动回收 | tmp 名 `builtin-<nanoTime>.frp` 唯一化 + **finally 必删** |
| A2 | 无并发守卫 | B1a：install 校验进行中同名 tmp 被重写 → **校验失败/异常复现** | Activity 重建（旋转屏）双开本流程：两线程互踩同名 tmp，后写者 truncate 正在校验的文件 → 内置包误报「校验未通过」；且双跑浪费 9MB IO | `AtomicBoolean builtinInstalling` 守卫（`compareAndSet` 抢占，finally 复位），与一键提权 `flowRunning` 同模式 |

### A1 详情

```java
// 修前：共享名 + 仅正常路径删除
File tmp = new File(getCacheDir(), "builtin.frp");
...
final Frp.Result r = Frp.install(tmp, filesDir);
tmp.delete();          // install 抛异常 / 写盘中断时跳过 -> 残留

// 修后：唯一名 + finally 必删
tmp = new File(getCacheDir(), "builtin-" + System.nanoTime() + ".frp");
...
} finally {
    ...
    if (tmp != null) { try { tmp.delete(); } catch (Throwable ignored) {} }
    builtinInstalling.set(false);
}
```

### A2 详情

竞态窗口：`install()` 对 9MB 包跑全量 CRC 校验需数十~数百 ms。旋转屏触发 Activity 重建
→ `onCreate` 再次调用 `autoInstallBuiltin()` → 此刻 `hasActive` 仍为 false（首次尚未装完）
→ 第二个线程以同名 tmp truncate 重写 → 第一个线程的 `ZipFile` 读到被截断内容 → Bad CRC /
校验失败，界面误报「内置包校验未通过（APK 可能损坏）」。B1a 用「install 进行中被重写」
模型稳定复现；B1b 对照（唯一 tmp 名）install 完好。

## 判定记录

### 修前基线（15/17，A 组 6/8）

- **FAIL A1**：`shared_name=True finally_delete=False unique_name=False`
- **FAIL A2**：未发现并发守卫
- PASS A3~A8：走 `Frp.install` 完整校验无旁路、`hasActive` 短路（手动导入优先）、
  流 finally 关闭、后台线程 + `ui.post`、常量与 assets 文件名一致、失败有日志
- B 组 9/9 事实实证全过（含 B1a 竞态复现、B2a 残留复现、B3b/B3c 旁路拒收）

### 修后复验（17/17 全绿）

A 组 8/8 + B 组 9/9。另跑 `BuiltinCheck` 回归 11/11：
内置包 install / hasActive / info / 手动覆盖 install / release 自动释放 10 项 /
shell 命令契约完好。

## B 组实证结论（风险真实性）

| 项 | 结论 |
|---|---|
| B1a | 共享 tmp 名：install 进行中被重写 → 校验失败/异常 **复现** |
| B1b | 唯一 tmp 名：外部重写别的文件 → install 完好 |
| B2a | 修前模式异常路径残留 **复现**（3049423 B） |
| B2b | finally 清理 → 0 残留 |
| B3a | 完整内置包 install 通过（校验链全跑，**内置不豁免**） |
| B3b | 截断 2/3 的包必须拒绝（防「内置即信任」旁路） |
| B3c | 4 字节伪 zip 必须拒绝 |
| B4a/b | 搬运/执行命令契约不回退（10 项物料、显式列出、无通配符） |

## 产物核验

| 项 | 值 |
|---|---|
| APK | `FNERoot-通用壳-v29.apk` 9352096 B |
| md5 | `e0666b39d4b9…`（第八轮修复后重建；初版 `0dd2fb64…` 作废） |
| 签名 | v1+v2+v3 全签，证书 `90f74ef2…f957` 不变（可覆盖安装任意旧版） |
| 内置包 | `assets/FNE-AN00-5.4.295.frp` 9148269 B，解出 md5 `83023f6c…` 与源一致 |
| dex 特征 | `builtinInstalling` / `builtin-` / `nanoTime` / `autoInstallBuiltin` 全部在 dex |

## 边界与未闭环

- v2.9 内置自动就位 / 一键提权链仅有静态与 Java SE 实证，**真机未验证**。
- `.frp` 仍无数字签名；校验只防误配、损坏、散件与畸形输入。
- 累计缺陷 93 → **95**（+A1、A2）。`fne_local.sh` / `e` 一个字节未改。
