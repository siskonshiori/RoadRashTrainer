# Road Rash 95 Trainer（暴力摩托 30 周年纪念版修改器）

一个面向《Road Rash 95》（Steam 30 周年纪念版，`RoadRash95.exe`）的 Windows 32 位内存修改器。

项目完全通过**运行时内存补丁**工作：不修改游戏原始可执行文件、不修改存档。安装 Steam 启动器时只会把游戏目录中的 `RoadRash95.exe` 重命名，并生成带多车手补丁的 `RoadRash95_run.exe` 启动副本，可随时在修改器里一键还原。

> 本项目仅供个人学习、研究与单机娱乐使用，不分发任何游戏文件。Road Rash 及相关商标、素材归其各自权利人所有。

## 项目特点

- **纯 C# / .NET Framework 4.x**，零第三方依赖，单个 `csc` 命令即可编译出约 100 KB 的单文件 EXE。
- **按进程名附加**：修改器放在任何目录都可以，运行时按 `RoadRash95.exe` 查找进程，与自身路径无关。
- **补丁点逐字节校验**：附加前检查每个补丁位置的原始字节，游戏版本不匹配时直接拒绝，不会把错误字节写进游戏。
- **代码洞（code cave）注入**：所有钩子都在附加时动态分配的可执行内存里，退出游戏即完全失效。
- **游戏线程内完成关键逻辑**：速度、位置、淘汰判定等都在游戏线程的钩子里执行，避免后台线程与游戏物理产生竞态。
- **设置持久化**：车手数量、玩家车辆等设置保存在 `HKCU` 注册表，换电脑、换修改器目录都不会丢。
- **日志输出到桌面**：`%USERPROFILE%\Desktop\RoadRashTrainer.log`，方便跨机器排查。
- **可逆安装**：内置「卸载并还原游戏目录」，恢复原始 `RoadRash95.exe`。

## 功能列表

| 功能                 | 说明                                                                   |
| -------------------- | ---------------------------------------------------------------------- |
| 永不摔车             | 玩家不会被打下车，也不会被撞下车                                       |
| 攻击力倍数           | 放大拳 / 鞭 / 棍的伤害以及踢击的冲量，仅对玩家生效                     |
| 生命值回复速度       | 调整玩家生命回复速度                                                   |
| 步行速度             | 调整下车步行时的移动速度                                               |
| 氮气使用不消耗次数   | 喷射氮气不扣次数，不同车辆上限自动适配                                 |
| 氮气无冷却           | 喷射结束后不需要等待回充，可立即再次喷射                               |
| 自动获得武器         | 自动把手中武器设为棍棒或鞭子（二选一）                                 |
| 警察抓不到我         | 关闭警察抓捕判定，默认开启                                             |
| 车况与血量上限不下降 | 车况条与血量上限保持在满值                                             |
| 超级拳               | 玩家亲手击倒的 AI 会被淘汰，无法继续前进；按对象指针记录，支持超多车手 |
| 超级手               | 放宽玩家攻击的前后距离、方向限制与横向范围，仅对玩家生效               |
| 疾风步               | 撞击和任何路面都不减速；勾选后可在骑行状态按 `Tab` 手动起跳            |
| 大运                 | 撞击车手可直接将其撞下车；撞击汽车可把汽车抛飞                         |
| 车道宽度倍数         | 按倍数缩放赛道宽度（高风险，修改后需重新开始比赛）                     |
| 参赛车手数           | 1–10000，人多时建议先用 30 / 45 / 150 档位；超过 150 未经验证          |
| 玩家车辆选择         | 破旧摩托 / 运动摩托 / 超级摩托等 16 种车型，按价格标注                 |
| 召唤警察             | 比赛中按 `F8` 调用游戏原生生成函数召唤警察                             |

> 多车手与玩家车辆依赖「安装 Steam 启动器」。修改车手数或车辆后需要重新开始比赛才会生效。

## 运行要求

- Windows 10 / 11（32 位游戏进程）
- .NET Framework 4.x（Windows 10/11 自带 4.8 即可）
- 游戏：Steam 版《Road Rash 95》，主程序名为 `RoadRash95.exe`
- 建议以管理员身份运行修改器（需要打开游戏进程并写入内存）

## 工作原理（简述）

1. 通过进程名找到 `RoadRash95.exe`，读取模块基址。
2. 在目标进程内分配一块可执行内存作为代码洞。
3. 校验每个补丁点的原始字节，然后把跳转写入游戏代码，跳转目标指向代码洞中的桩代码。
4. 桩代码只修改必要的字段（速度、位置、状态、武器、车况等），随后跳回原流程。
5. 多车手模式在安装启动器时生成 `RoadRash95_run.exe`：在游戏镜像尾部注入 `.rrmod` / `.rrdata` 数据块，并完成重定位与名册指针切换。
6. 关闭游戏后所有运行时补丁自然消失；卸载启动器会还原原始文件。

## 仓库应包含的文件

开源仓库只需要以下文件（建议把目录重命名为 `RoadRashTrainer`）：

```text
TrainerApp.cs        主程序：UI、进程附加、补丁安装、所有功能逻辑
RacerPatchData.cs    多车手扩展所需的补丁清单、重定位表与数据
game.ico             编译时写入 EXE 的图标
README.md            本文件
LICENSE              MIT 许可证
```

可选补充：

```text
.gitignore           忽略构建产物、日志、游戏文件
screenshots/         界面截图（注意不要包含游戏素材）
```

**不要提交**以下内容：

- 游戏本体与资源：`RoadRash95.exe`、`RoadRash95_orig.exe`、`RoadRash95_run.exe`、`*.DLL`、`AUDIO/`、`DATA/`、`IMAGES/`、`VIDEO/`、`TEXT/`、`*.RRS`、`installScript.vdf`、`steam_autocloud.vdf`
- 参考修改器与压缩包：`RoadRash30thEnhancement-*.exe`、`_ref_*`、`rr_*.zip`
- 日志与调试输出：`*.log`、`debug.log`、`RoadRashTrainer.log`
- 构建产物：`RoadRashTrainer.exe`、`RoadRashTrainer_new.exe`、`TestModule.exe`、`__pycache__/`
- 历史实验文件：`TrainerApp.cpp`、`TrainerCore.cpp`、`app.rc`、旧 `build.cmd`、`apply_v*.py`、`gen_cave*.py`、`cave*.bin`、`_*.py`、`_*.txt`、`test_*.py`

> `RacerPatchData.cs` 中的多车手补丁数据来自对参考修改器的逆向整理。公开仓库前请自行确认相关授权与合规性。

## 构建

项目没有 `.sln` / `.csproj`，直接使用 .NET Framework 自带的 C# 编译器即可。

### 命令行构建

在源码目录（包含 `TrainerApp.cs`、`RacerPatchData.cs`、`game.ico`）打开 CMD 或 PowerShell：

```bat
"C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe" ^
  /nologo /target:winexe /platform:x86 /optimize+ ^
  /out:dist\RoadRashTrainer.exe ^
  /win32icon:game.ico ^
  /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll ^
  TrainerApp.cs RacerPatchData.cs
```

PowerShell 写法：

```powershell
& "C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe" /nologo /target:winexe /platform:x86 /optimize+ `
  /out:dist\RoadRashTrainer.exe /win32icon:game.ico `
  /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll `
  TrainerApp.cs RacerPatchData.cs
```

构建前先创建输出目录：

```bat
mkdir dist
```

如果系统安装了 Visual Studio 的 .NET Framework 开发组件，也可以在 Developer Command Prompt 中直接使用 `csc`，参数相同。

### 打包发布

1. 按上面的命令编译出 `dist\RoadRashTrainer.exe`。
2. 把 `README.md` 一起复制到 `dist`。
3. 将 `dist` 压缩为 `RoadRashTrainer-vX.Y.Z.zip`。
4. Release 中只上传修改器与说明，不要附带任何游戏文件或参考修改器。

目标机器只需要 .NET Framework 4.x，无需安装 SDK。

## 使用说明

1. 关闭游戏。
2. 以管理员身份运行 `RoadRashTrainer.exe`。
3. 修改器会自动定位游戏目录，优先级为：
    - 修改器所在目录
    - 上次记录的注册表路径
    - 自动扫描 Steam 所有库目录
    - 以上都失败时弹出文件夹选择框
4. 设置车手数量、玩家车辆等；编辑完成后会自动保存。
5. 点击「安装 Steam 启动器」，然后通过 Steam 或双击启动游戏。
6. 进入大厅或比赛后，让修改器附加到游戏进程，再按需勾选功能。
7. 不再使用时点击「卸载并还原游戏目录」，恢复原始文件。

## 配置与日志

- 配置：`HKEY_CURRENT_USER` 下由修改器写入，包含车手数量、玩家车辆等。
- 日志：`桌面\RoadRashTrainer.log`。

## 已知限制

- 参赛车手数超过 150 属于未验证区间；1000 人以上时游戏本身也可能不稳定，建议先用 30 / 45 / 150 测试。
- 车道宽度倍数属于高风险功能，修改后必须重新开始比赛。
- 修改器依赖固定的游戏版本与代码地址；游戏更新后补丁点校验会失败并拒绝附加。
- 所有功能仅对单机模式有意义。

## 许可证

本项目采用 MIT 许可证，详见 [LICENSE](LICENSE)。
