# geoip-24

IPv4 全量 `/24` 属性抽取。当前阶段只把各源数据抽成一张表，不做比对，不定算法，不发布最终国家库。

每个 IPv4 `/24` 一行，一共 `16777216` 行。缺数据就留空并写原因。

## 产物

- `slash24.csv.gz`：全量属性表
- `samples_check.csv`：固定样本行，只核对属性是否抽到
- `summary.json`：抽取统计
- `manifest.json`：每个输入的 URL、字节数、SHA256、是否镜像、是否沿用快照
- `rpsl_parse_stats.json`：各 WHOIS dump 的解析计数和失败样例

下载下来的原始文件留在 `data/`，geofeed 正文留在 `data/geofeed/`。

## 本地运行

```bash
go test ./...
export IPINFO_TOKEN=...          # 可选；缺失时 ipinfo 列记 source_missing
export MAXMIND_LICENSE_KEY=...   # 可选；缺失时 geolite2 列记 source_missing
export ARIN_API_KEY=...          # 可选；有则额外读取 ARIN bulk whois nets
go run ./cmd/extract
```

IPInfo Lite 和 MaxMind GeoLite2 都要自己注册，本仓库不带 token / license key。没配时任务继续，对应列记 `source_missing`。IP2Location LITE 和 DB-IP Country Lite 不需要 key。

- IPInfo：打开 https://ipinfo.io/signup 注册，在后台拿到 token，本地 `export IPINFO_TOKEN=...`，GitHub 仓库 Settings → Secrets and variables → Actions 里新增 `IPINFO_TOKEN`
- MaxMind GeoLite2：打开 https://www.maxmind.com/en/geolite2/signup 注册，在账户里生成 license key，本地 `export MAXMIND_LICENSE_KEY=...`，GitHub Actions 新增 `MAXMIND_LICENSE_KEY`

Loyalsoldier/geoip 发布的 `Country.mmdb` 不是原始 MaxMind，它把中国换成了 china-operator-ip。它的 `release` 分支确实放了 `GeoLite2-Country-CSV.zip`，但那是第三方再分发。当前抽取仍然优先走 MaxMind 官方下载；没 key 时先空着 GeoLite2 列，不影响 IP2Location 和 DB-IP。

下载缓存在 `data/`，结果在 `out/`。

## GitHub Actions

工作流：`.github/workflows/extract.yml`

- `workflow_dispatch`
- 每日 `0 18 * * *` UTC

| Secret | 用途 | 缺失时 |
|---|---|---|
| `IPINFO_TOKEN` | IPInfo Lite | 任务继续，该列 `source_missing` |
| `MAXMIND_LICENSE_KEY` | GeoLite2 Country CSV | 同上 |
| `ARIN_API_KEY` | ARIN bulk whois nets | 任务继续，ARIN 登记改用公开 IRR dump `arin.db.gz` |

BGP 输入：

- `https://bgp.tools/table.txt`：前缀和 origin ASN
- `https://bgp.tools/table.jsonl`：同上，外加 Hits。jsonl 里有、txt 里没有的前缀也会写入
- `https://bgp.tools/asns.csv`：ASN 名称、class、登记 CC。这里的 CC 只作审计字段，不当落地国家
- RouteViews `route-views2` 最新 RIB
- RIPE RIS `latest-bview.gz`

登记输入：

- 五家 delegated
- RIPE / APNIC / AFRINIC / LACNIC WHOIS dump
- LACNIC CSV 只补 RPSL 没盖到的段
- ARIN IRR `https://ftp.arin.net/pub/rr/arin.db.gz`
- 如有 `ARIN_API_KEY`，再读 ARIN bulk whois nets

v2dat 产物：

`https://github.com/johnny-jyj/v2dat/releases/latest/download/mosdns_rule.zip`

## 属性表列

基础：`prefix` `reserved` `allocated`

bgp.tools：`bgp_announced` `bgp_longest_prefix` `bgp_longest_asn` `bgp_longest_asn_name` `bgp_longest_asn_class` `bgp_longest_asn_asns_cc` `bgp_longest_len` `bgp_longest_hits` `bgp_covering_prefixes` `bgp_origin_asns` `bgp_origin_asn_names` `bgp_moas` `bgp_more_specific_than_24` `bgp_source`

RouteViews：`rv_announced` `rv_longest_prefix` `rv_longest_asn` `rv_longest_len` `rv_covering_prefixes` `rv_origin_asns` `rv_moas` `rv_more_specific_than_24` `rv_source`

RIPE RIS：`ris_announced` `ris_longest_prefix` `ris_longest_asn` `ris_longest_len` `ris_covering_prefixes` `ris_origin_asns` `ris_moas` `ris_more_specific_than_24` `ris_source`

delegated：`delegated_rir` `delegated_cc` `delegated_status` `delegated_date` `delegated_start` `delegated_value` `delegated_covers_full_24`

inetnum：`inetnum_cc` `inetnum_netname` `inetnum_status` `inetnum_org` `inetnum_descr` `inetnum_range` `inetnum_prefixlen` `inetnum_rir` `inetnum_geofeed_url` `inetnum_source` `inetnum_kind` `inetnum_cover_chain`

父段：`parent_cc` `parent_netname` `parent_status` `parent_org` `parent_range` `parent_rir` `parent_geofeed_url` `parent_top_cc` `parent_top_netname` `parent_top_range` `parent_top_rir` `parent_top_geofeed_url`

跨 RIR 对照：`inetnum_any_cc` `inetnum_any_netname` `inetnum_any_range` `inetnum_any_rir` `inetnum_any_geofeed_url`

geofeed：`geofeed_cc` `geofeed_url` `geofeed_url_from` `geofeed_prefix` `geofeed_status`

集合：`china_rir_cover` `v2dat_cloud` `v2dat_cloud_sources` `cloud` `cloud_sources` `v2dat_anycast` `v2dat_anycast_sources` `arin_region`

国家库：`ipinfo_cc` `ipinfo_status` `ipinfo_countries` `ip2location_cc` `ip2location_status` `ip2location_countries` `dbip_cc` `dbip_status` `dbip_countries` `geolite2_cc` `geolite2_status` `geolite2_countries`

审计：`notes`

`bgp_longest_asn_asns_cc` 是 ASN 在 `asns.csv` 里的登记国家，不是 `/24` 落地国家。

## 许可与署名

- IPInfo Lite：CC BY-SA 4.0，https://ipinfo.io
- IP2Location LITE：CC BY-SA 4.0，https://lite.ip2location.com
- DB-IP Country Lite：CC BY 4.0，https://db-ip.com
- MaxMind GeoLite2：GeoLite EULA，https://www.maxmind.com

不要把 MaxMind 原始库文件提交进 git。
