# Mahoro Phase 2 规则 provider 交接

本轮实现 inline、文件和 HTTP/HTTPS 规则 provider。整单元进度 **52 / 187**。单元状态和剩余依赖见 [迁移地图](MAP.md)。

## 本轮交付

- `rule-providers` 支持 Domain、IPCIDR 和 Classical 规则，文件及 HTTP 源可读取 YAML、文本和 MRS。转发路径支持 `RULE-SET`、`src` 和 `no-resolve`，控制面支持 `GET /providers/rules` 和 `PUT /providers/rules/{name}`。
- 文件保存或原子替换后自动刷新。HTTP 源支持自定义请求头、命名代理、ETag、本地缓存、大小限制和周期刷新。失败时继续使用最后一次成功加载的规则。Front Door 的 `-t` 校验 provider 配置，既有 Go 回退保留错误文案与标准输入。
- [规则 provider 实机用例](app-cases/rule-provider-parity.py) 共 **33/33**，包括 inline 12/12、文件 10/10、HTTP 11/11。独立二进制和 Front Door 均通过，Front Door 实机回退日志为空。另实测了 HTTPS 自定义 CA 与三个 `-t` provider 用例。
- 规则资源下一步接入 `proxy-providers`、代理组 `use:` 与 `/providers/proxies`。规则 provider 的 bundle 文件源、DNS 规则集接线和 MRS 压缩字节对齐仍待完成。后续继续使用 `rust-anything`，每个通过验证的功能点各提交一次。

复现实机对照

```sh
cargo build -p mahoro-cli
python3 rust/app-cases/rule-provider-parity.py
```

## Wave 2E 交付

- `mahoro-api` 提供版本、配置查询与热更新、代理和代理组选择及延迟测试、规则开关、连接快照及关闭、DNS 查询、缓存清理和持久化存储。连接、流量、内存和日志支持 WebSocket。控制面支持 Bearer、WebSocket 查询令牌和 CORS。
- `mahoro-cli` 从 YAML 文件、标准输入或 Base64 加载 RawConfig，启动 HTTP、SOCKS 和 Mixed TCP 监听器。支持端口热切换、SIGHUP 重新加载、SIGINT/SIGTERM 关闭和每秒流量统计。控制面支持 TCP、服务端 TLS 和 Unix socket，同时提供本地 External UI。
- 独立命令提供 `-d`、`-f`、`-ext-ctl`、`-secret`、`-t`、`-v`、`age`、`generate` 和 `convert-ruleset`。常规守护进程入口已接入 Front Door，`RUST_ANYTHING_UNIT_DAEMON=original` 可切回参考实现。

## 验证

- 本轮工作区 `cargo fmt --check`、`cargo clippy --workspace --all-targets -- -D warnings` 和 `cargo test --workspace` 通过，**66/66**。
- [实机对照脚本](app-cases/controller-parity.py) 启动独立的 Mahoro 和参考 mihomo，控制面 **78/78**，VLESS、ECH 和 Sudoku 生成器 **4/4**。控制面用例覆盖 REST 状态码、响应 JSON、鉴权与 CORS、WebSocket 帧、DNS A 查询、真实代理流量和连接关闭。独立二进制和 Front Door 均通过，实机用例的 Front Door 回退日志为空。
- 独立进程实测还覆盖了 TLS 证书校验与鉴权、Unix socket、端口冲突回滚、热换监听地址、SIGHUP 和存储重启持久化。
- [历史 Whole-App Replay](app-cases/replay-report.md) 对 Front Door 为 **20/20**，回退率 **30.0% (6/20)**。独立二进制为 **14/20**。六个差异是四个 MRS 压缩字节用例、一个无效 YAML 报错文案和一个版本输出。Mahoro 品牌版本格式见 [ADR-006](DECISIONS.md#adr-006-品牌标识与第三方-gui面板版本兼容)。
- `rust-anything obligations . --check` 报告 **22 blockers**，包括 16 个 CLI flag 与 6 个未 attested 的检测族。waived、attested、bound 各为 **0**。

复现实机对照

```sh
cargo build -p mahoro-cli
python3 rust/app-cases/controller-parity.py
```

## 后续兼容范围

- 上游代理 provider、升级、应用重启、外部 DoH 和 Geo 数据更新路由，以及透明代理和其他入站类型仍待迁移。日志流当前覆盖 Rust 守护进程发出的配置事件与存储错误。
- Windows named pipe、控制面 TLS 客户端认证与服务端 ECH、SIGHUP 重绑控制面监听器仍待实现。Unix socket 使用 `0600`，仅供进程所属用户访问。
- 完整迁移和切流以 [迁移地图](MAP.md)、[架构决议](DECISIONS.md) 与 obligations 门禁为准。后续会话使用 `rust-anything` 技能。
