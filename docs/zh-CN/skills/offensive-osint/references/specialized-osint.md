> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/offensive-osint/references/specialized-osint.md](../../../../../skills/offensive-osint/references/specialized-osint.md)

# 威胁情报、加密货币、媒体、地理、区域、Telegram OSINT

> `offensive-osint` 技能的参考内容。原为单体 SKILL.md 的 §29 + §30 + §31 + §32 + §37 + §38（2026-05-02 为体积/加载效率而重构）。

## 29. 威胁情报与 IOC

- 厂商 / CERT 公告：CISA/NSA/CSA 联合公告、CERT-EU、NCSC-UK、JPCERT/CC、CERT-UA。
- [MISP Project](https://www.misp-project.org/) 和公开 MISP feed。
- [OpenCTI](https://www.opencti.io/) —— CTI 知识图谱。
- [Malpedia](https://malpedia.caad.fkie.fraunhofer.de/) —— 恶意软件家族、YARA、参考资料。
- [ThreatFox](https://threatfox.abuse.ch/)、[URLHaus](https://urlhaus.abuse.ch/)、[SSLBL](https://sslbl.abuse.ch/)。
- [MalwareBazaar](https://bazaar.abuse.ch/) —— 基于哈希的样本共享。
- [PhishTank](https://www.phishtank.com/)、[OpenPhish](https://openphish.com/)。

### 29.1 恶意软件分析与沙箱

- 静态： [pefile](https://github.com/erocarrera/pefile)、[FLOSS](https://github.com/mandiant/flare-floss)、[capa](https://github.com/mandiant/capa)。
- 相似度：SSDEEP、TLSH。
- 沙箱：[ANY.RUN](https://any.run/)、[Hybrid Analysis](https://www.hybrid-analysis.com/)、[CAPE](https://capesandbox.com/)、[Tria.ge](https://tria.ge/)。
- 情报：[Intezer](https://analyze.intezer.com/)（代码复用）、[VirusTotal](https://www.virustotal.com/) —— **注意：上传内容会变为公开**。
- TLS：[JA3](https://github.com/salesforce/ja3)、[JA4](https://github.com/FingerprinTLS/ja4)。

### 29.2 漏洞优先级排序数据源

方法论见配套技能 §28。此处列出具体数据源。

| 来源                           | URL                                                                                             | 它告诉你的信息                                  |
| ------------------------------ | ----------------------------------------------------------------------------------------------- | ----------------------------------------------- |
| **NVD**                        | `https://nvd.nist.gov/vuln/search`（或 API `services.nvd.nist.gov/rest/json/cves/2.0`）         | 基础 CVE 目录，含 CVSS v2/v3 分数。             |
| **EPSS**                       | `https://www.first.org/epss/`（CSV 位于 `https://epss.cyentia.com/epss_scores-current.csv.gz`） | 未来 30 天内被利用的概率，0.0-1.0。每日更新。   |
| **CISA KEV**                   | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`           | 已被证实在野利用的 CVE + 联邦机构修复截止日期。 |
| **ExploitDB**                  | `https://www.exploit-db.com/`；离线数据库通过 `searchsploit`                                    | POC 代码存在性（Metasploit、Python、shell）。   |
| **Metasploit module catalog**  | `https://www.rapid7.com/db/modules/`（或 `msfconsole > search cve:CVE-2024-XXXX`）              | 自动化可用性。                                  |
| **InTheWild.io**               | `https://inthewild.io/`                                                                         | 社区维护的“正在被积极利用”追踪器。              |
| **OpenCVE**                    | `https://www.opencve.io/`                                                                       | 时间线 + 观察列表 + 告警。                      |
| **Trickest CVE → POC mapping** | `https://github.com/trickest/cve`                                                               | 自动生成的 CVE → 公开 POC 仓库链接。            |
| **GitHub Security Advisories** | `https://github.com/advisories`                                                                 | 按语言 / 按生态系统的公告。                     |
| **MITRE CVE List**             | `https://cve.mitre.org/cve/`                                                                    | 官方 CVE 注册表。                               |
| **VulnDB**                     | `https://vulndb.cyberriskanalytics.com/`                                                        | 付费；商业增强信息。                            |
| **OSV.dev**                    | `https://osv.dev/`                                                                              | 开源漏洞数据库；JSON API。                      |
| **Vulncheck KEV**              | `https://vulncheck.com/kev`                                                                     | 扩展 KEV feed（比 CISA 更多）。                 |
| **Tenable Research**           | `https://www.tenable.com/research`                                                              | Tenable 的 CVE 详情增强信息。                   |
| **Qualys ThreatPROTECT**       | `https://threatprotect.qualys.com/`                                                             | Qualys 的威胁上下文增强信息。                   |

**工作流：**
```bash
# 1. Get EPSS score for a CVE
curl -sk "https://api.first.org/data/v1/epss?cve=CVE-2024-3400" | jq '.data[0]'

# 2. Check if in CISA KEV
curl -sk https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | \
  jq '.vulnerabilities[] | select(.cveID == "CVE-2024-3400")'

# 3. Check ExploitDB
searchsploit cve 2024-3400

# 4. Check Metasploit
msfconsole -q -x "search cve:2024-3400; exit"
```

**批量优先级排序**（给定包含 N 个 CVE 的 Nuclei 扫描输出）：
```bash
# Extract CVEs from nuclei JSON output
jq -r '.info.classification.["cve-id"][]?' nuclei-results.json | sort -u > cves.txt

# Annotate each with EPSS + KEV
while IFS= read -r CVE; do
  EPSS=$(curl -sk "https://api.first.org/data/v1/epss?cve=$CVE" | jq -r '.data[0].epss // "N/A"')
  KEV=$(curl -sk https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | \
    jq --arg c "$CVE" '.vulnerabilities[] | select(.cveID == $c) | .vulnerabilityName // empty')
  KEV_FLAG=$([ -n "$KEV" ] && echo "KEV" || echo "")
  echo "$CVE | EPSS:$EPSS | $KEV_FLAG"
done < cves.txt | sort -t: -k2 -nr
```

---

## 30. 加密货币 OSINT

### 30.1 区块链浏览器

| 链          | 浏览器                                                                                       |
| ----------- | -------------------------------------------------------------------------------------------- |
| Bitcoin     | [Blockchain.com](https://www.blockchain.com/explorer), [Blockchair](https://blockchair.com/) |
| Ethereum    | [Etherscan](https://etherscan.io/)                                                           |
| BNB Chain   | [BSCScan](https://bscscan.com/)                                                              |
| Polygon PoS | [PolygonScan](https://polygonscan.com/)                                                      |
| Solana      | [Solscan](https://solscan.io/)                                                               |
| 多链        | [OKLink](https://www.oklink.com/)（免费增值）、[Cielo](https://cielo.io/)                    |

### 30.2 L2 / Rollup 浏览器

| L2            | 浏览器                                                                 | 备注                              |
| ------------- | ---------------------------------------------------------------------- | --------------------------------- |
| Arbitrum      | [Arbiscan](https://arbiscan.io/)                                       | Optimistic rollup；7 天挑战窗口。 |
| Optimism      | [Optimistic Etherscan](https://optimistic.etherscan.io/)               | Optimistic rollup；7 天挑战窗口。 |
| Base          | [BaseScan](https://basescan.org/)                                      | OP Stack。                        |
| Blast         | [Blastscan](https://blastscan.io/)                                     | OP Stack 衍生。                   |
| Scroll        | [Scrollscan](https://scrollscan.com/)                                  | zkEVM。                           |
| zkSync Era    | [zkSync Era Block Explorer](https://explorer.zksync.io/)               | zkRollup；更快的最终性。          |
| Polygon zkEVM | [PolygonScan zkEVM](https://zkevm.polygonscan.com/)                    | zkEVM。                           |
| StarkNet      | [Voyager](https://voyager.online/)、[StarkScan](https://starkscan.co/) | Cairo VM；不同的地址派生方式。    |
| 跨 L2         | [L2Beat](https://l2beat.com/)                                          | 风险框架 + TVL 对比。             |

### 30.3 交易追踪与分析

- [Arkham](https://www.arkhamintelligence.com/) —— 多链、实体标签、图谱、告警。
- [TRM](https://www.trmlabs.com/) —— 地址/交易图谱。
- [MetaSleuth](https://metasleuth.io/) —— 可视化资金流。
- [Breadcrumbs](https://www.breadcrumbs.app/)（免费增值）—— 可视化作图 + 标签。
- [Bubblemaps](https://bubblemaps.io/) —— 持有者集中度。
- [Whale Alert](https://whale-alert.io/) —— 大额交易监控。
- [Chainalysis](https://www.chainalysis.com/) / [Crystal Blockchain](https://crystalblockchain.com/) —— 专业分析。
- [GraphSense](https://graphsense.info/) —— 开源加密分析。
- [Nansen](https://www.nansen.ai/) —— Smart Money 标签（付费）。
- [Dune](https://dune.com/) —— 自定义查询。
- [Token Sniffer](https://tokensniffer.com/) —— 蜜罐/骗局检测。

### 30.4 NFT / 交易所 / 跨链桥

- [OpenSea](https://opensea.io/)、[NFTScan](https://www.nftscan.com/)、[DappRadar](https://dappradar.com/)、[CoinGecko](https://www.coingecko.com/)、[CoinMarketCap](https://coinmarketcap.com/)、[Glassnode](https://glassnode.com/)。
- 跨链桥：[Socketscan](https://socketscan.io/)、[L2Beat Bridges](https://l2beat.com/bridges)、[Pulsy](https://pulsy.io/)。

---

## 31. 媒体情报

### 31.1 反向图片与面部搜索

- [Google Images](https://images.google.com/)、[TinEye](https://tineye.com/)、[Yandex Images](https://yandex.com/images/)（俄罗斯/东欧表现强）、[PimEyes](https://pimeyes.com/en)、[FaceCheck](https://facecheck.id/)。

### 31.2 图片取证

- [Forensically](https://29a.ch/photo-forensics/)、[ExifTool](https://exiftool.org/)、[Jimpl](https://jimpl.com/)、[Jeffrey's EXIF Viewer](http://exif.regex.info/exif.cgi)、[FOCA](https://www.elevenpaths.com/labstools/foca)、[Metagoofil](https://www.edge-security.com/metagoofil.php)、[C2PA Verify](https://verify.contentauthenticity.org/)。

### 31.3 视频分析

- [YouTube Data Viewer](https://citizenevidence.amnestyusa.org/)、[InVID & WeVerify](https://www.invid-project.eu/tools-and-services/invid-verification-plugin/)、[YouTube Geo Tag](https://mattw.io/youtube-geofind/location)、[MediaInfo](https://mediaarea.net/en/MediaInfo)、Snap Map。

### 31.4 媒体类浏览器扩展

- [Fake News Debunker (InVID & WeVerify)](https://chrome.google.com/webstore/detail/fake-news-debunker-by-inv/mhccpoafgdgbhnjfhkcmgknndkeenfhe)。
- [RevEye Reverse Image Search](https://chrome.google.com/webstore/detail/reveye-reverse-image-sear/kejaocbebojdmebagkjghljkeefgimdj)。
- [EXIF Viewer Pro](https://chrome.google.com/webstore/detail/exif-viewer-pro/mmbhfeiddhndihdjeganjggkmjapkffm)。
- [Wayback Machine Extension](https://chrome.google.com/webstore/detail/wayback-machine/fpnmgdkabkmnadcjpehmlllkndpkmiak)。
- [Search by Image](https://chromewebstore.google.com/detail/search-by-image/cnojnbdhbhnkbcieeekonklommdnndci)。

---

## 32. 地理空间情报

### 32.1 卫星与地图

- [Google Maps](https://www.google.com/maps)、[Bing Maps](https://www.bing.com/maps/)。
- [Sentinel Hub EO Browser](https://apps.sentinel-hub.com/eo-browser/)、[NASA Worldview](https://worldview.earthdata.nasa.gov/)、[Zoom Earth](https://zoom.earth/)。
- [Wayback Imagery](https://livingatlas.arcgis.com/wayback/) —— 历史卫星影像。
- [NASA FIRMS](https://firms.modaps.eosdis.nasa.gov/map/)、[Open Infrastructure Map](https://openinframap.org/)、[Windy](https://www.windy.com/)。

### 32.2 地理定位工具

- [Mapillary](https://www.mapillary.com/app)、[KartaView](https://kartaview.org/)、[Overpass Turbo](https://overpass-turbo.eu/)、[SunCalc](https://www.suncalc.org/)、[GeoNames](https://www.geonames.org/)、[PeakVisor](https://peakvisor.com/)、[GeoGuesser tips](https://somerandomstuff1.wordpress.com/2019/02/08/geoguessr-the-top-tips-tricks-and-techniques/)。

**街景：** Google Street View、[Apple Maps](https://maps.apple.com/)、[Yandex Maps](https://yandex.com/maps/)、[Baidu Maps](https://map.baidu.com/)。

### 32.3 航班 OSINT

- [FlightRadar24](https://www.flightradar24.com/)、[FlightAware](https://www.flightaware.com/)、[RadarBox](https://www.radarbox.com/)。
- [ADSBExchange](https://www.adsbexchange.com/) —— 未经过滤。
- [Planespotters](https://www.planespotters.net/) —— 机队/机体历史。
- [AirFrames](https://www.airframes.org/)、[JetPhotos](https://www.jetphotos.com/)。

### 32.4 海事 OSINT

- [MarineTraffic](https://www.marinetraffic.com/)、[VesselFinder](https://www.vesselfinder.com/)、[FleetMon](https://www.fleetmon.com/)。
- [Global Fishing Watch](https://globalfishingwatch.org/map/) —— 船舶行为 + AIS 间隙分析。

---

## 37. 区域搜索引擎

- **俄罗斯 / 独联体：** [Yandex](https://yandex.com/)、[Mail.ru Search](https://go.mail.ru/)。
- **中国：** [Baidu](https://www.baidu.com/)、[Sogou](https://www.sogou.com/)、[360 Search](https://www.so.com/)。
- **俄罗斯社交：** [VK](https://vk.com/)、[OK.ru](https://ok.ru/)。
- **中国社交：** [Weibo](https://weibo.com/)、[Bilibili](https://www.bilibili.com/)、[Zhihu](https://www.zhihu.com/)、[Douyin](https://www.douyin.com/)。

---

## 38. Telegram 与即时通讯情报

- [TGStat](https://tgstat.com/) —— 频道分析 + 搜索。
- [Telemetr](https://telemetr.io/) —— 频道增长、重叠、转发。
- [Combot](https://combot.org/) —— 群组分析（部分付费）。
- [TelegramDB Search Bot](https://t.me/TGdb_bot) —— 基础 Telegram OSINT。
- [Discord ID](https://discord.id/) —— 基础 Discord 账户信息。
- [Sogou Weixin search](https://weixin.sogou.com/) —— 微信公众号。
- 查看公开 Telegram 频道：`https://t.me/s/<channel>`。

---
