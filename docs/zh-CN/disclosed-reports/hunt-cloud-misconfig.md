> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/hunt-cloud-misconfig.md](../../disclosed-reports/hunt-cloud-misconfig.md)

# hunt-cloud-misconfig：模式库

> `hunt-cloud-misconfig` 背后的模式与可验证公开示例。面向操作者的参考，并非完整枚举。目标已泛化；报告 URL 已引用。提炼自已公开披露的 HackerOne 报告。

云/基础设施配置错误之所以有回报，是因为攻击面巨大且证据直接：匿名读取私有存储桶、登录管理控制台、使用默认凭据的代理服务。下方披露集中在暴露的管理/CI 控制台、公开产物中的云凭据、开放的对象存储，以及暴露的数据/消息服务。

## 引用的公开示例

### 暴露在互联网上的管理端/CI 控制台，弱认证或任意账户皆可登录 → RCE

- **来源：** 一个生产 Jenkins 实例接受任意有效的 Google 账户登录，从而可执行作业（<https://hackerone.com/reports/231460>，$15,000）。
- **模式形态：** 一个 CI/管理控制台（Jenkins、Grafana、Kibana、Airflow、云控制台）可从互联网访问，且使用弱 SSO（“任意 Google 账户”）、默认凭据或跳过登录。控制台访问 → 任意作业/构建执行 → RCE 与密钥窃取。
- **关键技巧：** 对控制台做指纹识别（favicon、`/login`、响应头），然后测试是否接受*任意*账户或未限定范围的 SSO 域。在 Jenkins 上，进入后 `/script`（Groovy 控制台）即为 RCE。停止前以只读方式确认访问权限。
- **为何重要：** 一个暴露的 CI 控制台 = 代码执行 + 流水线密钥。通常为 Critical。

### 提交到公开产物中的云/SaaS 凭据

- **来源：** 公开 GitHub 仓库中的云 IdP API 密钥，可授予基础设施访问权限（<https://hackerone.com/reports/716292>）。
- **模式形态：** AWS/GCP/IdP/SaaS 密钥被提交到公开仓库、gist 或随产品发布的产物中。与受限的客户端密钥不同，这些密钥携带基础设施/管理作用域：持有即获得环境的控制台或 API 访问权限。
- **关键技巧：** 扫描组织的公开仓库 + 成员的仓库（trufflehog、gitleaks），并以只读方式验证作用域（`sts get-caller-identity`、IdP `whoami`）。与 `hunt-source-leak` 重叠；当该凭据能解锁*云基础设施*时保留在此处。
- **为何重要：** 单个泄露密钥即可直接攻陷基础设施。

### 公开/全局可写的对象存储

- **来源：** 一个公开可读的 S3 存储桶暴露内部资产（<https://hackerone.com/reports/1021906>，$2,900）；一个开放 S3 存储桶允许匿名列举和下载（<https://hackerone.com/reports/361438>）。
- **模式形态：** S3/GCS/Azure 存储桶允许匿名 `GetObject`/`ListBucket`（数据暴露）或 `PutObject`/`PutObjectAcl`（全局可写 → 内容注入、供应链攻击）。存储桶名称可从组织/应用名称推测。
- **关键技巧：** 枚举存储桶名称（`<org>-assets`、`<app>-prod`、排列组合），测试匿名 `ListBucket` 和一个无害的 `PutObject`。公开*写*远比公开读更严重，务必两者都测。
- **为何重要：** 出现频率最高的云发现项；写权限可串联到存储型 XSS/供应链攻击。

### 暴露的数据/消息服务，使用默认认证或无认证

- **来源：** 一个暴露在互联网上的预发环境 RabbitMQ 代理，使用默认凭据（<https://hackerone.com/reports/753602>）。
- **模式形态：** 消息代理（RabbitMQ/Kafka）、数据库（Redis/Elasticsearch/Mongo）或管理端口在互联网可达，使用默认（`guest:guest`）或缺失认证，暴露队列、数据，而且其中往往流动着实时的凭据/令牌。
- **关键技巧：** 对公网网段扫描代理/数据库管理端口（15672、9200、6379、27017）；测试默认凭据和未认证的管理 API。上报前抓取流经其中的内容。
- **为何重要：** 非生产代理经常携带生产密钥；因此从 `hunt-source-leak` 移到这里，因为枢轴点是暴露的*服务*，而不是源码产物。

### 更多已公开披露报告（本类别）

体现上述模式的其他高价值公开披露；完整技术请阅读原文。

- <https://hackerone.com/reports/352869>：$1000
