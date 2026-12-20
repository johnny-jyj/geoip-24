# geoip-24

当前阶段只做 IPv4 全量 `/24` 属性抽取。算法未定，生成流程不做比对，不产出最终国家库。这一阶段的目标是把各源数据抽全。

- 一行一个 `/24`，总数 16777216
- 各源字段原样抽出，缺数据留空
- inetnum 按 delegated 的 RIR 取，同时保留跨 RIR 对照列和完整覆盖链
- BGP 同时保留 bgp.tools、RouteViews、RIPE RIS，只记广播属性，不写国家
- 原始下载和 geofeed 正文留在 `data/`
- 密钥只走环境变量 / GitHub Secrets
- `manifest.json` 里的 token / license key / apikey 必须打码
- 没改完、没核对完不许 commit；永远不许 push
