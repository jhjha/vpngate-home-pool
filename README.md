# vpngate-home-pool

通过 GitHub Actions 每天定时从 VPN Gate 公开接口抓取最新可用的日/韩 TCP OpenVPN 节点，输出标准 Mihomo `proxy-provider` 格式文件：

- `vpngate-jp.yaml`（日本 8 节点，电脑端）
- `vpngate-kr.yaml`（韩国 8 节点，电脑端）
- `vpngate-jp-lite.yaml`（日本 4 节点，iOS 精简防闪退）
- `vpngate-kr-lite.yaml`（韩国 4 节点，iOS 精简防闪退）

> 仅包含公开的 VPN Gate 志愿节点，不包含任何个人机场信息或敏感配置。
