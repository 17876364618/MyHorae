# OPlus FastChg Ptrace Hook (`chg_ptrace_hook`)

针对 OPPO Find X8 (`PKB110` / Android 15) 的**零系统目录挂载**充电曲线自定义方案。通过纯 Rust 实现的 `ptrace` 单进程注入与 ELF64 GOT 表劫持，将 `vendor.oplus.hardware.charger-V12-service` 对 `/odm/firmware/fastchg/*` 的读取重定向到 `/data/oplus_lib/<文件名>`，并提供 KernelSU WebUI 可视化编辑与热重载。

## 目录结构

- `Cargo.toml`：Rust Workspace 配置
- `chg_inject/`：ARM64 `ptrace` + `memfd_create` + `android_dlopen_ext` 单进程注入器源码
- `chg_hook/`：`libchg_hook.so` ELF64 GOT Hook 动态库源码（拦截 `open`、`__open_2`、`openat`、`fopen`、`access`、`stat`、`std::basic_filebuf::open`）
- `module/`：无系统目录挂载的 KernelSU 模块目录
  - `tools/chg_inject` & `tools/libchg_hook.so`：注入器与 Hook 动态库（放在模块目录内，不污染 `/data/oplus_lib/`）
  - `customize.sh` & `service.sh`：自动将 `/odm/firmware/fastchg/` 下的官方充电温控表复制一份到 `/data/oplus_lib/` 并执行单进程注入
  - `webroot/index.html` & `webroot/chg_ctl.sh`：WebUI 可视化编辑与保存重载

## 编译与打包

```bash
cargo build --release
cp target/release/chg_inject module/tools/chg_inject
cp target/release/libchg_hook.so module/tools/libchg_hook.so
```
