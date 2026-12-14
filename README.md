# Syz Security 0.5.2_test

Windows 10 / 11 内核级杀毒软件，5 个独立可执行模块 + 1 个内核驱动，最终打包为 `Syz Security_Setup.exe`。

## 模块

| 文件 | 说明 |
| --- | --- |
| `Syz Security.exe` | 主界面：绿色大勾、三种扫描、关于、启动即弹出 360 配置向导、自动更新 |
| `Scan.exe` | 手动扫描器：`--quick` / `--full` / `--custom` |
| `RealtimeProtection.exe` | 实时防护：全类型文件扫描，命中隔离并弹原生 Toast |
| `log.exe` | 日志驻留：命名管道 `\\.\pipe\SyzLog`，按天落盘、30 天清理 |
| `SyzService.exe` | 系统服务：驱动加载、测试签名、守护实时防护、安全中心注册 |
| `SyzKernel.sys` | 内核驱动：设备 `\\.\SyzKernel`，上送进程创建事件 |

## 目录

```
shared.h            公共头文件（16 个模块：路径/日志/哈希/HTTP/JSON/配置/
                    启发式/360云查/隔离区/Toast/内核通道/WSC/更新/自保护/自启）
main.cpp            主界面 + 配置向导 + 关于 + 自动更新
scan.cpp            扫描器
realtime.cpp        实时防护
log.cpp             日志驻留
service.cpp         系统服务 / 驱动装载 / 测试签名
setup.cpp           安装卸载程序（内嵌全部资源）
payload.h           安装包资源清单（build-all.ps1 同步生成 setup.rc）
driver/SyzKernel.c  内核驱动源码
build-all.ps1       一键构建脚本
```

## 构建

需要 Visual Studio 2022（MSVC x64）+ Windows SDK + WDK（本工程使用 SDK/WDK `10.0.28000.0`）。

```powershell
powershell -ExecutionPolicy Bypass -File .\build-all.ps1
```

产物在 `build\dist`，安装包为 `build\dist\Syz Security_Setup.exe`。

## 安装与驱动签名

1. 以管理员运行 `Syz Security_Setup.exe`。
2. 安装程序会：释放文件 → 安装服务 → 加载 `SyzKernel.sys` → 写入 `testsigning on` 与 `nointegritychecks on` → 建立开机任务 `Syz Security Boot Config` → 注册 Windows 安全中心 → 创建快捷方式。
3. **首次安装必须重启一次**，重启后测试签名生效，驱动才能加载（主板开启 Secure Boot 时会拒绝 `testsigning`，需先在 BIOS 关闭）。
4. 开机任务会以 SYSTEM 权限在每次开机时重新确认测试签名状态。

## 360 云查配置

首次启动主界面之前会弹出「360 云服务配置向导」：

- 【配置（保存）】：填写接口地址与 `API 密钥`，密钥格式 `AppID:SALT`（360 网关需要 Key + Secret 双值签名），保存后云查启用。
- 【跳过】：不保存密钥直接进入主界面，底部显示灰字「360云服务未配置，云检测不可用」，云查与云实时查询关闭。

默认接口：`https://api.f.360.cn/files/std/internal/v2/specimen_detail`

## Toast 通知

标题固定 `Syz's Studio.Syz Security`：风险告警正文为「检测到恶意文件，已隔离/已拦截」，第三行小字为威胁路径；扫描无威胁时正文为「本次扫描未发现威胁」。实现方式是写临时 xml + ps1，调用 `ToastNotificationManager`，8 秒后自动清理临时文件。

## 关于“接管 Windows 安全中心”的实际效果

本程序会写入 `HKLM\SOFTWARE\Syz's Studio\Syz Security`（DisplayName / ProductState / Enabled）、
设置 `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\ForcePassiveMode=1`，并向 `wscsvc` 发送刷新指令。

需要说明的两点限制（诚实告知，避免误判）：

1. Windows 安全中心只对**带有效数字签名并完成 WSC 注册**的安全产品展示状态；本工程未签名，
   因此安全中心界面可能仍然显示“Windows Defender 正在保护”，这是系统策略，不是程序 bug。
2. `ForcePassiveMode=1` 会让 Defender 进入被动模式，真实杀毒能力完全依赖本程序。
   卸载时 `SyzService.exe --release` 与安装程序都会删除该策略值，恢复 Defender 主动模式。

## 隔离区

`C:\隔离区`，不自动创建，首次隔离时建立。文件为 `SYZQ1` 头 + 滚动 XOR 加密，原路径写在头部，可在程序内还原。

## 版本与更新

`Syz Security.exe` 启动后会请求
`https://api.github.com/repos/SYSTEM-YRL-MEMZ/Syz_Security/releases/latest`，
与本地 `0.5.2_test` 比较，发现更高版本则提示下载 `Syz Security_Setup.exe` 并以 `/S` 静默安装。

## 作者

By：Bilibili@SYSTEM-YRL-MEMZ
主页：https://space.bilibili.com/3546663157238494