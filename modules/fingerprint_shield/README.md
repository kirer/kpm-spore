# fingerprint_shield

`fingerprint_shield` 是一个 Android ARM64 KPM 模块，用于对指定 UID 进程返回伪造的设备指纹与系统环境信息。

它工作在 syscall hook 层，不直接改内核真实状态，而是在系统调用返回用户态前改写用户可见结果。

## 功能

模块当前覆盖两大类路径：

| 类别 | 覆盖内容 |
|---|---|
| 直接读取路径 | `/proc/cpuinfo`, `/proc/meminfo`, `/proc/version`, `/proc/sys/kernel/random/boot_id`, `/proc/device-tree/chosen/atag,devinfo`, `/proc/self/attr/prev`, `/proc/thread-self/attr/current`, CPU topology / cpufreq / thermal / refresh-rate 相关 sysfs, `build.prop` 文本路径, 部分 property 文件直接 `read` 路径 |
| Android property 路径 | `/dev/__properties__/u:object_r:*:s0` 这类 property 文件的 `read`, `mmap` 后的 property 区内容替换, `getprop` 输出兜底修正 |

## 生效条件

模块不会默认影响所有进程，必须同时满足：

- `enable=1`
- `focus_uid_set=1`
- 当前进程 UID 等于 `focus_uid`

也就是说，只有你明确设置了目标 UID 后，模块才真正开始工作。

## Profile

支持以下 profile：

- `android`
- `apple`
- `hybrid`
- `stealth`
- `stealth_apple`
- `stealth_qcom`

这些 profile 会影响：

- cpuinfo
- meminfo
- proc/version
- uname
- boot_id
- build.prop / property 输出
- CPU 频率与 thermal 数据
- session 下的动态 IMEI / serial

## 内置身份信息

模块内部带了两组身份池：

- Apple-like slot 池
- Qualcomm-like slot 池

这些信息定义在 [identity.c](/Users/kirer/projects/kpm/kpm-spore/modules/fingerprint_shield/identity.c)。

### Apple-like slot 池

| Slot | model | brand | manufacturer | device | product | platform | hardware | fingerprint |
|---|---|---|---|---|---|---|---|---|
| 1 | `Phone16,2` | `apple` | `Apple` | `T8150` | `applelite_global` | `t8150` | `T8150` | `apple/T8150/applelite:13/TP1A.240109.001/240109:user/release-keys` |
| 2 | `Phone16,1` | `apple` | `Apple` | `T8140` | `applelite_cn` | `t8140` | `T8140` | `apple/T8140/applelite:13/TP1A.240109.001/240109:user/release-keys` |
| 3 | `Phone17,3` | `apple` | `Apple` | `T8250` | `applelite_pro` | `t8250` | `T8250` | `apple/T8250/applelite:14/UP1A.250101.001/250101:user/release-keys` |

附带字段还包括：

- `family`
- `board_id`
- `kernel_release`
- `kernel_version`
- `proc_version`
- `bogomips`

### Qualcomm-like slot 池

| Slot | model | brand | manufacturer | device | product | platform | hardware | fingerprint |
|---|---|---|---|---|---|---|---|---|
| 1 | `SM8750-01` | `qcom` | `Qualcomm` | `kalama_pro` | `qcom_global` | `kalama` | `SM8750` | `qcom/kalama/qcom_global:14/UP1A.250101.001/250101:user/release-keys` |
| 2 | `SM8650-02` | `qcom` | `Qualcomm` | `pineapple_plus` | `qcom_cn` | `pineapple` | `SM8650` | `qcom/pineapple/qcom_cn:14/UP1A.250101.001/250101:user/release-keys` |
| 3 | `SM8550-03` | `qcom` | `Qualcomm` | `lanai_ultra` | `qcom_ultra` | `lanai` | `SM8550` | `qcom/lanai/qcom_ultra:13/TP1A.240501.001/240501:user/release-keys` |

同样附带：

- `family`
- `board_id`
- `kernel_release`
- `kernel_version`
- `proc_version`
- `bogomips`

### 动态身份信息

除了上面的固定 slot 信息，模块还会按 session 动态生成：

- IMEI
- serial

这两个值在同一 session 内保持一致，跨 session 会变化。

## 会伪装哪些信息

模块会伪装的内容可以按下面几组理解：

| 类别 | 典型路径 / 键 | 会改变的内容 |
|---|---|---|
| CPU / SoC / kernel | `/proc/cpuinfo`, `/proc/version`, `uname -a`, `/proc/device-tree/chosen/atag,devinfo`, `online/present/possible`, `cpufreq/*` | CPU revision, BogoMIPS, Hardware / SoC, kernel release/version, CPU cluster 频率 |
| 内存 | `/proc/meminfo` | `MemTotal`, `MemFree`, `MemAvailable`, `Buffers`, `Cached` |
| 启动与系统身份 | `/proc/sys/kernel/random/boot_id`, `ro.build.fingerprint`, `ro.product.model`, `ro.product.device`, `ro.product.name`, `ro.product.manufacturer`, `ro.board.platform`, `ro.bootloader`, `ro.boot.bootreason`, `ro.serialno`, `ro.boot.serialno`, `ro.ril.oem.imei` | boot_id, fingerprint, model/device/product/platform/manufacturer, bootloader, boot reason, serial, IMEI |
| 刷新率 / 热 | thermal zone, fb0 mode / modes, drm mode, `fps`, `dfps`, `refresh_rate` | thermal 值、分辨率、刷新率 |
| SELinux | `/proc/self/attr/prev`, `/proc/thread-self/attr/current`, `/sys/fs/selinux/context` | 进程可见的 SELinux 上下文 |
| Property 文件 / mmap | `/dev/__properties__/u:object_r:*:s0`, `getprop` | property 文本值、mmap 区内容、`getprop` 最终输出 |

### Property 文件清单

模块当前会处理这些 property sefile：

| 类别 | sefile |
|---|---|
| build / fingerprint | `build_prop`, `build_bootimage_prop`, `build_vendor_prop`, `build_odm_prop`, `build_attestation_prop`, `fingerprint_prop` |
| serial | `serialno_prop`, `sno_prop`, `vendor_sno_prop`, `miui_sno_prop` |
| device id / imei | `deviceid_prop`, `vendor_deviceid_prop`, `miui_deviceid_prop` |
| SoC / platform | `soc_prop`, `cpu_variant_prop`, `vendor_mtk_soc_prop`, `vendor_qcom_soc_prop`, `vendor_soc_prop` |
| boot | `bootloader_prop`, `bootloader_boot_reason_prop`, `last_boot_reason_prop` |
| exported / radio | `exported_default_prop`, `exported_system_prop`, `radio_prop` |

## Profile 行为概览

下面是当前实现层面的简化对照：

| profile | 身份风格 | uname | boot_id | property / build_prop |
|---|---|---|---|---|
| `android` | Android / MTK 风格 | 伪装 | 固定 spoof UUID | Android / MTK 风格 |
| `apple` | Apple-like | 伪装成 Darwin 风格 | 固定 Apple-like 值 | Apple-like |
| `hybrid` | 混合风格 | 伪装 | 固定 hybrid UUID | hybrid |
| `stealth` | 轻扰动 Android | 默认不改 | `bootid_lite=1` 时扰动 | 轻扰动 |
| `stealth_apple` | Apple-like slot 轮换 | `uname_lite=1` 时改 | `bootid_lite=1` 时扰动 | Apple-like slot |
| `stealth_qcom` | Qualcomm-like slot 轮换 | `uname_lite=1` 时改 | `bootid_lite=1` 时扰动 | Qualcomm-like slot |

## 控制接口

模块通过 `ctl0` 运行时配置。

常用参数：

- `uid=<十进制UID>`: 设置目标 UID
- `uid=off`: 取消目标 UID
- `enable=0|1`: 关闭/开启模块
- `log=0|1`: 关闭/开启事件日志
- `mmap_audit=0|1`: 关闭/开启 mmap 审计日志
- `profile=android|apple|hybrid|stealth|stealth_apple|stealth_qcom`
- `uname_lite=0|1`
- `bootid_lite=0|1`
- `clear`: 重置状态

快捷 profile 写法也支持：

- `android`
- `apple`
- `hybrid`
- `stealth`
- `stealth_apple`
- `stealth_qcom`
- `applelite`
- `qcomlite`

### 示例

只让包 `com.github.kirer.app_fingerprint` 生效，已知 UID 为 `10262`：

```sh
kpatch kpm ctl0 kpm-fingerprint-shield clear,uid=10262,profile=android,enable=1,log=1,mmap_audit=1
```

切换到 `stealth_qcom`：

```sh
kpatch kpm ctl0 kpm-fingerprint-shield clear,uid=10262,profile=stealth_qcom,enable=1,log=1
```

关闭模块：

```sh
kpatch kpm ctl0 kpm-fingerprint-shield enable=0
```

取消目标：

```sh
kpatch kpm ctl0 kpm-fingerprint-shield uid=off
```

## 推荐配置模板

下面给几个可直接复用的配置模板。

### 1. Android 风格伪装

适合先验证基础链路是否工作。

```sh
kpatch kpm ctl0 kpm-fingerprint-shield clear,uid=<TARGET_UID>,profile=android,enable=1,log=1,mmap_audit=1
```

特点：

- CPU / meminfo / boot_id / uname / getprop 都会走 Android / MTK 风格
- 最适合调试和联调

### 2. Apple-like 风格伪装

```sh
kpatch kpm ctl0 kpm-fingerprint-shield clear,uid=<TARGET_UID>,profile=apple,enable=1,log=1,mmap_audit=1
```

特点：

- `uname`
- `build fingerprint`
- model / product / manufacturer

都会转成 Apple-like 风格。

### 3. Stealth Apple-like

```sh
kpatch kpm ctl0 kpm-fingerprint-shield clear,uid=<TARGET_UID>,profile=stealth_apple,enable=1,log=0,mmap_audit=0,uname_lite=1,bootid_lite=1
```

特点：

- 使用 slot 池轮换
- 更适合压低日志噪声
- `uname` 和 `boot_id` 只在 lite 打开时改动

### 4. Stealth Qualcomm-like

```sh
kpatch kpm ctl0 kpm-fingerprint-shield clear,uid=<TARGET_UID>,profile=stealth_qcom,enable=1,log=0,mmap_audit=0,uname_lite=1,bootid_lite=1
```

特点：

- 使用 qcom slot 池轮换
- 适合想伪装成 Qualcomm 平台设备的场景

### 5. 最小日志交付配置

```sh
kpatch kpm ctl0 kpm-fingerprint-shield clear,uid=<TARGET_UID>,profile=android,enable=1,log=0,mmap_audit=0
```

特点：

- 关闭事件日志
- 关闭 mmap 审计日志
- 更适合非排障使用

## 加载与使用

### 1. 构建

```sh
cmake --build build --target fingerprint_shield
```

产物：

```text
build/fingerprint_shield/fingerprint_shield.kpm
```

### 2. 设备侧加载

本模块已经适配 `KPatch-Next` 的设备侧 `kpatch` 控制面。

```sh
adb push build/fingerprint_shield/fingerprint_shield.kpm /data/local/tmp/fingerprint_shield.kpm
adb shell su -c 'PATH=/data/adb/modules/KPatch-Next/bin:$PATH kpatch kpm load /data/local/tmp/fingerprint_shield.kpm'
```

### 3. 配置目标 UID

```sh
adb shell su -c 'PATH=/data/adb/modules/KPatch-Next/bin:$PATH kpatch kpm ctl0 kpm-fingerprint-shield clear,uid=10262,profile=android,enable=1,log=1,mmap_audit=1'
```

### 4. 验证

```sh
adb shell su 10262 -c 'head -n 6 /proc/cpuinfo'
adb shell su 10262 -c 'head -n 5 /proc/meminfo'
adb shell su 10262 -c 'cat /proc/sys/kernel/random/boot_id'
adb shell su 10262 -c 'uname -a'
adb shell su 10262 -c 'getprop ro.product.model'
adb shell su 10262 -c 'getprop ro.build.fingerprint'
```

## 当前已验证范围

已完成本地与真机双侧验证：

### 本地验证

- `modules/fingerprint_shield/test/run_host_tests.sh`
- `cmake --build build --target fingerprint_shield`

### 真机验证

已在目标 UID `10262` 上验证通过：

- `/proc/cpuinfo`
- `/proc/meminfo`
- `/proc/sys/kernel/random/boot_id`
- `uname -a`
- `getprop ro.product.model`
- `getprop ro.build.fingerprint`
- 直接读取 `build_prop` property 文件文本

## 设计说明

模块内部大致分为这些部分：

- `module.c`: KPM 入口/出口
- `control.c`: `ctl0` 配置入口
- `config.c`: 参数解析
- `state.c`: 全局状态
- `fd_map.c`: fd -> path 映射
- `hooks.c`: syscall hook 编排
- `identity.c`: session / identity slot / 动态 IMEI / serial
- `render.c`: 各类伪造文本与属性内容生成
- `targets.c`: 目标路径判断与 property 扫描替换
- `format.c`: 模块内 `snprintf` 替代实现

### read / pread 路径

`read` / `pread64` 会先根据 fd 回查路径，再按目标路径构造伪造内容并写回用户空间。

### mmap 路径

property 文件的 `mmap` 会被复制到内核缓冲区，扫描替换后再写回映射区。

### getprop 路径

当前实现除了 `mmap/read` 路径外，还保留了一个严格约束的 stdout 兜底：

- 仅对 `comm=getprop`
- 仅在输出内容精确匹配已知真实值时生效

这是为了确保真机上 `getprop` 的最终输出与 spoof 结果一致。

## 注意事项

### 1. 默认不会生效

模块加载后虽然默认 `enable=1`，但 `focus_uid_set=0`，所以默认不会影响任何进程。

### 2. 目标 UID 必须准确

请先确认目标包 UID，再配置模块：

```sh
adb shell dumpsys package <包名> | grep userId=
```

### 3. 这是定向模块，不是全局系统补丁

设计目标是只影响单个 UID，不是修改整机对所有进程的可见结果。

### 4. property 路径仍有工程折中

虽然真机 `getprop` 已经打通，但当前实现仍保留少量 device-oriented fallback 与 stdout 兜底逻辑。

这意味着：

- 它更偏“工程可用”
- 不是一个完全纯粹的 property-area 结构解析实现

### 5. 并发风险已下降，但仍建议保守使用

当前状态和 fd 映射已经恢复同步，不再是空锁实现，但这仍是内核侧 hook 模块，建议只在明确目标场景里使用，不要长期无差别挂在复杂多进程环境中。

### 6. 日志可能暴露行为

`log=1` 时会记录命中路径与部分 spoof 事件。正式使用时如果不需要排障，建议关闭：

```sh
kpatch kpm ctl0 kpm-fingerprint-shield log=0
```

### 7. `getprop` 路径是双层方案

当前 `getprop` 的效果由两层共同保证：

- property 文件 `read/mmap` 替换
- 受限 stdout `write/writev` 兜底

所以如果你在设备上只验证 `getprop`，不代表模块只改了 `getprop`。  
它实际上还会改 `/proc` / sysfs / property 文件 / `uname` 这些底层读取路径。

### 8. 建议先开日志，验证通过后再关

推荐流程：

1. 先用：
   - `log=1`
   - `mmap_audit=1`
2. 确认目标 UID 的几个关键路径已命中
3. 再切换到：
   - `log=0`
   - `mmap_audit=0`

这样排障成本最低。

## 已知限制

- 真机验证目前是基于你提供的设备环境完成的，不代表所有 ROM / 所有 property 布局都完全一致。
- `getprop` 这条链路依赖 `mmap` 路径和受限 stdout 兜底共同完成。
- `pid/tgid` 在某些内核环境下可能回退到 task-key，而不是完全语义正确的真实 pid/tgid。

## 调试建议

查看模块是否已加载：

```sh
adb shell su -c 'PATH=/data/adb/modules/KPatch-Next/bin:$PATH kpatch kpm list'
```

查看模块信息：

```sh
adb shell su -c 'PATH=/data/adb/modules/KPatch-Next/bin:$PATH kpatch kpm info kpm-fingerprint-shield'
```

查看日志：

```sh
adb shell su -c 'dmesg | grep "\\[fps\\]" | tail -n 200'
```

卸载模块：

```sh
adb shell su -c 'PATH=/data/adb/modules/KPatch-Next/bin:$PATH kpatch kpm unload kpm-fingerprint-shield'
```

## 排障 Checklist

如果模块“看起来没生效”，按这个顺序查：

### 1. 确认模块已加载

```sh
adb shell su -c 'PATH=/data/adb/modules/KPatch-Next/bin:$PATH kpatch kpm list'
```

确认列表里有：

```text
kpm-fingerprint-shield
```

### 2. 确认 `ctl0` 参数已生效

执行一次配置命令后看返回：

```sh
kpatch kpm ctl0 kpm-fingerprint-shield clear,uid=<TARGET_UID>,profile=android,enable=1,log=1,mmap_audit=1
```

返回里至少要看到：

- `enable=1`
- `focus_uid_set=1`
- `focus_uid=<TARGET_UID>`

### 3. 确认你测试的进程 UID 正确

很多“没生效”其实是 UID 打错了。

```sh
adb shell dumpsys package <package> | grep userId=
```

或直接在目标 UID 下执行：

```sh
adb shell su <TARGET_UID> -c 'id'
```

### 4. 先测最稳定的路径

优先测这些：

```sh
adb shell su <TARGET_UID> -c 'head -n 6 /proc/cpuinfo'
adb shell su <TARGET_UID> -c 'head -n 5 /proc/meminfo'
adb shell su <TARGET_UID> -c 'cat /proc/sys/kernel/random/boot_id'
adb shell su <TARGET_UID> -c 'uname -a'
```

因为这些路径最容易看到结果。

### 5. 再测 property 路径

```sh
adb shell su <TARGET_UID> -c 'getprop ro.product.model'
adb shell su <TARGET_UID> -c 'getprop ro.build.fingerprint'
adb shell su <TARGET_UID> -c 'head -n 8 /dev/__properties__/u:object_r:build_prop:s0'
```

### 6. 看 `dmesg` 是否有命中日志

```sh
adb shell su -c 'dmesg | grep "\\[fps\\]" | tail -n 200'
```

重点看是否出现：

- `ctl0`
- `stage=open`
- `stage=spoof`
- `stage=mmap`

### 7. 如果是 `getprop` 不生效

先区分是哪层失效：

- `/proc` 已变，但 `getprop` 没变  
  说明更可能是 property 路径或 stdout 兜底问题

- `build_prop` 文本读出来已变，但 `getprop` 没变  
  说明更可能是 property mmap / `getprop` 输出链路问题

- 所有路径都没变  
  优先怀疑 UID 没命中或 `ctl0` 没配对

## 交付建议

如果你准备把它当“长期常驻模块”使用，建议：

### 推荐上线参数

```sh
kpatch kpm ctl0 kpm-fingerprint-shield clear,uid=<TARGET_UID>,profile=android,enable=1,log=0,mmap_audit=0
```

### 推荐保留习惯

- 升级 ROM 后重新验证一次
- 目标 APP 大版本更新后重新验证一次
- 修改 profile 后重新验证 `/proc` 与 `getprop`

### 不建议的做法

- 不验证 UID 就直接开
- 长期开 `log=1`
- 同时把很多不相关进程都设成目标
- 把当前实现当成“所有 Android ROM 通用”的无差别方案

## 测试流程（当前版本验证步骤）

### 前提

- 手机已连接 adb，已 root（KernelSU）
- 模块已编译并推送到 `/data/local/tmp/fingerprint_shield.kpm`

### 1. 模块加载与配置

```bash
# 卸载旧模块（如有）
adb shell 'su -c "PATH=/data/adb/modules/KPatch-Next/bin:\$PATH kpatch kpm unload kpm-fingerprint-shield"'

# 加载新模块
adb shell 'su -c "PATH=/data/adb/modules/KPatch-Next/bin:\$PATH kpatch kpm load /data/local/tmp/fingerprint_shield.kpm"'

# 配置目标 UID 和伪装参数
# uid=<目标进程UID>  profile=stealth_apple  uname_lite=1 启用uname伪装
adb shell 'su -c "PATH=/data/adb/modules/KPatch-Next/bin:\$PATH kpatch kpm ctl0 kpm-fingerprint-shield clear,uid=<TARGET_UID>,profile=stealth_apple,enable=1,log=0,mmap_audit=0,uname_lite=1"'

# 验证返回包含：
# ok enable=1 focus_uid_set=1 focus_uid=<TARGET_UID> uname_lite=1
```

### 2. 用 C 测试程序完整验证（推荐）

编译测试程序（源码在 `/tmp/fps_test2.c`）：

```bash
aarch64-linux-android31-clang -static -o /tmp/fps_test2 /tmp/fps_test2.c
adb push /tmp/fps_test2 /data/local/tmp/
```

以目标 UID 身份运行（模块只拦截目标 UID 的 syscall）：

```bash
adb shell 'su -c "/data/local/tmp/fps_test2 <TARGET_UID>"'
```

示例输出（UID=10265）：

```
=== FPS Test ===
UID=10265
[/proc/cpuinfo] Processor: AArch64 Processor rev 4 (aarch64)
[/proc/meminfo] MemTotal:        8126464 kB
[/proc/version] Linux version 6.12.58-android16 ...
[/proc/sys/kernel/random/boot_id] 8f3c7d22-6a18-4fe8-9a5b-b5d21d8c4e71
[/sys/devices/system/cpu/online] 0-7
[/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq] 600000
[uname -r] 6.12.58-android16
=== done ===
```

各字段对比：

| 字段 | 真实值（root 下读取） | 伪装值（C 测试程序输出） |
|---|---|---|
| `/proc/cpuinfo` | `processor: 0, BogoMIPS: 26.00` | `Processor: AArch64 Processor rev 4` |
| `/proc/meminfo` | `MemTotal: 7657668 kB` | `MemTotal: 8126464 kB` |
| `/proc/version` | `5.10.101-android12-9-...` | `6.12.58-android16` |
| `boot_id` | `44969316-75dc-...` | `8f3c7d22-6a18-4fe8-9a5b-b5d21d8c4e71` |
| `cpu/online` | `0-7` | `0-7`（8核一致） |
| `cpufreq` | 动态变化 | 固定值 |
| `uname -r` | `5.10.101-android12-9-...` | `6.12.58-android16` |

### 3. Android 测试 APP（FPS Test）

包名 `com.github.kirer.testfingerprint`。

```bash
# 配置模块对测试 APP 生效
adb shell 'su -c "PATH=/data/adb/modules/KPatch-Next/bin:\$PATH kpatch kpm ctl0 kpm-fingerprint-shield enable=1,uid=10266,profile=stealth_apple,log=0,mmap_audit=0,uname_lite=1"'

# 重启测试 APP
adb shell am force-stop com.github.kirer.testfingerprint
adb shell am start -W -n com.github.kirer.testfingerprint/.MainActivity
```

APP 界面关键字段：

- **os.version (sysprop)** → 系统属性缓存值，`System.getProperty("os.version")` 读取，VM 初始化时缓存的，hook 截不到
- **uname -r (direct)** → 通过 `Runtime.exec("uname -r")` 直接调 uname syscall，hook 生效

### 4. 日志查看

```bash
adb shell 'su -c "PATH=/data/adb/modules/KPatch-Next/bin:\$PATH kpatch kpm ctl0 kpm-fingerprint-shield log=1"'
adb shell 'su -c "/data/local/tmp/fps_test2 <TARGET_UID>"'
adb shell 'su -c "dmesg | grep \\[fps\\]"'
```

预期日志：

```
[seq=1 stage=spoof ... op=uname size=390]
[spoof ... path=/proc/sys/kernel/random/boot_id]
```

### 5. 切换回原目标 APP

```bash
adb shell 'su -c "PATH=/data/adb/modules/KPatch-Next/bin:\$PATH kpatch kpm ctl0 kpm-fingerprint-shield enable=1,uid=<ORIGINAL_UID>,profile=stealth_apple,log=0,mmap_audit=0,uname_lite=1"'
```

### 6. 一键综合测试

```bash
adb shell 'su -c "PATH=/data/adb/modules/KPatch-Next/bin:\$PATH kpatch kpm ctl0 kpm-fingerprint-shield clear,uid=<TARGET_UID>,profile=stealth_apple,enable=1,log=0,mmap_audit=0,uname_lite=1 && /data/local/tmp/fps_test2 <TARGET_UID>"'
```

### 当前已知限制

| 问题 | 原因 | 状态 |
|---|---|---|
| `compat_copy_to_user` 在 read after hook 中导致 NPE | MIUI MTK 内核兼容性 | 跳过写回，仅日志确认识别 |
| `/proc/version` 等文件 Android 12+ 不可直接读 | SELinux 限制 | 用 C 测试程序（`setuid`）绕过 |
| `Build.getSerial()` 崩溃 | 需 `READ_PHONE_STATE` 权限 | 已 try-catch |
| 锁未关抢占导致多线程死锁 | `preempt_disable` 不可用 | 已改为无锁读取 |
| 测试 APP os.version 显示真实值 | `System.getProperty` 在 VM 初始化时缓存的 | 用 `Runtime.exec("uname -r")` 替代 |

## 相关文件

- [module.c](/Users/kirer/projects/kpm/kpm-spore/modules/fingerprint_shield/module.c)
- [hooks.c](/Users/kirer/projects/kpm/kpm-spore/modules/fingerprint_shield/hooks.c)
- [targets.c](/Users/kirer/projects/kpm/kpm-spore/modules/fingerprint_shield/targets.c)
- [identity.c](/Users/kirer/projects/kpm/kpm-spore/modules/fingerprint_shield/identity.c)
- [render.c](/Users/kirer/projects/kpm/kpm-spore/modules/fingerprint_shield/render.c)
- [state.c](/Users/kirer/projects/kpm/kpm-spore/modules/fingerprint_shield/state.c)
- [fd_map.c](/Users/kirer/projects/kpm/kpm-spore/modules/fingerprint_shield/fd_map.c)
- [config.c](/Users/kirer/projects/kpm/kpm-spore/modules/fingerprint_shield/config.c)
- [control.c](/Users/kirer/projects/kpm/kpm-spore/modules/fingerprint_shield/control.c)
- [format.c](/Users/kirer/projects/kpm/kpm-spore/modules/fingerprint_shield/format.c)
- [fps.h](/Users/kirer/projects/kpm/kpm-spore/modules/fingerprint_shield/fps.h)
- [test/host_tests.c](/Users/kirer/projects/kpm/kpm-spore/modules/fingerprint_shield/test/host_tests.c)
- [test/run_host_tests.sh](/Users/kirer/projects/kpm/kpm-spore/modules/fingerprint_shield/test/run_host_tests.sh)
