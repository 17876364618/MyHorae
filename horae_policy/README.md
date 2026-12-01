# Horae温控策略自定义 (v2.8)

- **模块 ID**: `horae_policy`
- **模块名称**: `Horae温控策略自定义`
- **作者**: `汲水拾遗`
- **交流 QQ 群**: `1098137020`

## 功能简介

针对 OPPO / OnePlus / Realme 机型内置的 `/system_ext/bin/horae` 温控守护进程打造的 Material Design 3 + 莫奈动态取色 KernelSU WebUI 调控模块。

### 核心特性

1. **原厂 ODM 壳温拟合模型无损自动合并**
   - 自动将 `/system_ext/etc/horae/horae.conf` 基础模板与 `/odm/etc/horae/horae_target.conf` 中的本机 Project 专属 `shell_temp_fitting_model` 深度合并，彻底解决传统模块覆盖 `/data/oplus_lib/horae.conf` 后丢失壳温拟合系数导致温控失灵的问题。
2. **动态档位增删与行内「⋮ 更多」弹窗**
   - 动态识别不同机型的温控档位数量，支持首部/尾部增删档位，以及通过任意档位右侧的 **「⋮ 更多」** 弹窗在该档上下插入新档位、删除档位、独立调节该档降温回落阈值差（`UP - DN`）。
3. **Android HAL 严重度限制映射与广播上报一体化**
   - 每行档位内直接集成 `上报 / 不报`（`thermal_status_report`）开关胶囊。
   - 在任意档位的「⋮ 更多」弹窗内可直接将该档位绑定至 7 级 Android Thermal HAL 状态（`NONE` ~ `SHUTDOWN`），并附带完整的限制级别说明。
4. **全局温控温度偏移滑条**
   - 支持 `-10°C ~ +15°C` 左右滑动实时调节全档位温度偏移（`0°C` 即原厂默认基准）。
5. **1s 无阻塞硬件 NTC 传感器监控与拟合系数精调**
   - 切换至「壳温拟合」页自动开启 1 秒无阻塞刷新，支持调整 `front`、`back`、`frame`、`battery` 等全部拟合部位的常数偏置（`const_coeff`）与多维传感器权重（`coefficient`）。
6. **启动配置差异检测 & 卸载自动还原**
   - 每次打开 WebUI 自动检测系统当前生效配置与上次保存配置是否一致，若被系统重置则弹窗提示一键同步恢复。
   - 卸载或禁用模块时，通过 `uninstall.sh` 与 `service.sh` 自动清理 `/data/oplus_lib/horae.conf` 覆盖层并还原至原厂温控状态。
7. **充电曲线自定义与实时限流投票监控（v2.8 新增限流投票行）**
   - 实时充电状态卡新增「限流投票」状态行，展示 SVOOC 底层（DTBO曲线/上层温控/电池温度/满电限流）及 `/proc/oplus-votable` 各投票者限流数值，自动标红最终最低生效项。
   - 通过 `tools/chg_inject`（ptrace 注入）将 `tools/libchg_hook.so`（GOT Hook）注入 `vendor.oplus.hardware.charger-*-service`，按 `/data/adb/horae_policy/charging_*.txt` 改写充电曲线。
   - 状态卡右上角开关独立控制是否注入；关闭后写入 `chg_disabled` 标记并重载充电服务（不注入）。
   - 支持自定义 / 原厂数据源切换，曲线列表与温控阈值列表风格统一。
8. **分区独立开关与部署**
   - 温控阈值与壳温拟合共用状态卡开关（启用 = 部署，关闭 = 回滚原厂）；每页 FAB 仅部署当前分区。
9. **系统设置**
   - 充电曲线原始文本编辑、充电服务守护控制（启用 / 重载 / 停用 / 恢复原厂）。
   - 全局备份管理：备份 `horae.conf` 与全部充电曲线（`gbackup_*`，保留最近 10 份），支持恢复与删除。
10. **机型通用**
    - 快充固件路径（`/odm/firmware/fastchg/*/`）与充电服务名均动态匹配，不依赖具体机型。

### 控制脚本

- `webroot/horae.sh`：温控配置读写、部署、回滚、`backup_global` / `backups` / `restore` / `del_backup`。
- `webroot/chg_ctl.sh`：`read <name> [current|factory]`、`enable`、`disable`、`reload`。

### 源码

充电注入器 / Hook 的 Rust 源码位于源码包 `chg_rust/`（`chg_inject`、`chg_hook`），需使用 Android NDK 交叉编译为 `aarch64-linux-android`。