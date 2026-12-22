> 仅供文档查阅的简体中文译本，不是运行时提示词，请勿复制回 skills/ 或 commands/ 目录。英文原文：[skills/offensive-osint/references/dork-corpus.md](../../../../../skills/offensive-osint/references/dork-corpus.md)

# Dork 语料库与 GitHub 代码搜索 Dork

> `offensive-osint` 技能的参考内容。原为单体 SKILL.md 的 §18 + §19（2026-05-02 为体积/加载效率而重构）。

## 18. Dork 语料库 —— 80+ 模板，9 个类别

将 `{domain}` 替换为目标域名（例如 `example.com`），将 `{company}` 替换为公司名称（例如 `Acme Corporation`）。通过 Google、Bing、Brave、DuckDuckGo、Yandex、Baidu 运行 —— 不同引擎返回的结果不同。

### 18.1 文件

```
site:{domain} filetype:env
site:{domain} ext:env OR ext:ini OR ext:cfg OR ext:conf
site:{domain} ext:sql OR ext:sqlite OR ext:dump OR ext:bak
site:{domain} ext:pem OR ext:key OR ext:p12 OR ext:pfx
site:{domain} ext:log
site:{domain} intitle:"index of"
site:{domain} inurl:.git OR inurl:/.git/
site:{domain} inurl:backup OR inurl:.bak OR inurl:old
site:{domain} ext:yml OR ext:yaml
site:{domain} ext:properties
```

### 18.2 管理 / 登录面板

```
site:{domain} inurl:admin OR inurl:login OR inurl:sso OR inurl:dashboard
site:{domain} intitle:"phpMyAdmin"
site:{domain} intitle:"Jenkins"
site:{domain} intitle:"Grafana"
site:{domain} intitle:"Kibana"
site:{domain} intitle:"Splunk"
site:{domain} (intitle:"login" OR intitle:"sign in")
site:{domain} intitle:"GitLab"
site:{domain} intitle:"Swagger" OR intitle:"OpenAPI"
site:{domain} inurl:phpinfo
```

### 18.3 密钥 / 凭据泄露

```
"{domain}" ("api_key" OR "apikey" OR "access_token")
"{domain}" (password OR passwd OR pwd)
site:pastebin.com "{domain}"
site:ghostbin.com "{domain}"
site:rentry.co "{domain}"
site:gist.github.com "{domain}"
site:hastebin.com "{domain}"
"{domain}" "BEGIN RSA PRIVATE KEY"
```

### 18.4 云 / CI / 影子 IT

```
site:s3.amazonaws.com "{domain}"
site:storage.googleapis.com "{domain}"
site:blob.core.windows.net "{domain}"
site:digitaloceanspaces.com "{domain}"
site:trello.com "{domain}"
site:*.atlassian.net "{domain}"
site:dev.azure.com "{domain}"
site:bitbucket.org "{domain}"
site:firebaseio.com "{domain}"
site:herokuapp.com "{domain}"
```

### 18.5 文档 / 情报挖掘

```
site:{domain} filetype:pdf (confidential OR internal OR restricted)
site:{domain} filetype:xlsx OR filetype:csv
site:{domain} filetype:docx
site:scribd.com "{company}"
"{company}" filetype:pdf (salary OR payroll OR org-chart OR "organization chart")
site:linkedin.com/in "{company}"
site:slideshare.net "{company}"
```

### 18.6 漏洞指标

```
site:{domain} intext:"sql syntax" OR intext:"you have an error in your sql"
site:{domain} intext:"Warning: mysql_"
site:{domain} intext:"Fatal error:" intext:"on line"
site:{domain} intext:"stack trace" OR intext:"Traceback (most recent call last)"
"Apache/2.4.49" site:{domain}
"Server: nginx/1.14" site:{domain}
site:{domain} inurl:wp-content OR inurl:wp-includes
```

### 18.7 内部工具暴露

```
site:{domain} intitle:"Splunk"
site:{domain} intitle:"Grafana"
site:{domain} intitle:"Kibana"
site:{domain} intitle:"Prometheus Time Series"
site:{domain} intitle:"Jaeger UI"
site:{domain} intitle:"AlertManager"
site:{domain} intitle:"Argo CD"
site:{domain} intitle:"Sonarqube"
site:{domain} intitle:"Sentry"
site:{domain} intitle:"Confluence"
site:{domain} intitle:"Jira"
site:{domain} intitle:"GitLab"
site:{domain} intitle:"Gitea"
site:{domain} intitle:"Drone CI"
site:{domain} inurl:"/jenkins/"
```

### 18.8 备份 / 转储文件扩展名

```
site:{domain} ext:bak OR ext:backup OR ext:old OR ext:orig OR ext:save OR ext:swp
site:{domain} ext:tar OR ext:tar.gz OR ext:tgz OR ext:zip OR ext:rar OR ext:7z
site:{domain} ext:db OR ext:sqlite OR ext:sqlite3 OR ext:mdb
site:{domain} ext:dump OR ext:rdb OR ext:bson
site:{domain} (intext:"-- MySQL dump" OR intext:"PostgreSQL database dump")
site:{domain} ext:pcap OR ext:pcapng OR ext:cap
site:{domain} ext:core OR ext:hprof OR ext:dmp
```

### 18.9 行业特定（医疗 / 金融 / 政府）

```
# Healthcare
site:{domain} (filetype:pdf OR filetype:xlsx) (HIPAA OR PHI OR "patient records")
site:{domain} ("DICOM" OR "HL7" OR "ICD-10")

# Finance
site:{domain} (filetype:pdf OR filetype:xlsx) (SOC OR "audit report" OR "internal control")
site:{domain} (filetype:pdf OR filetype:xlsx) ("Form 10-K" OR "Form 10-Q" OR earnings)
site:{domain} ("SWIFT" OR "BIC" OR IBAN OR "wire transfer")

# Gov / public sector
site:{domain} (filetype:pdf OR filetype:doc) (FOUO OR "controlled unclassified" OR CUI)
site:{domain} (filetype:pdf OR filetype:xlsx) ("personnel security" OR clearance)
```

### 18.10 结果分类

运行后，按 URL 特征 → 标题线索 → 摘要正则 的顺序为每条结果评分：

- **CRITICAL URL 特征：** `.pem`、`.p12`、`.pfx`、`.key` 扩展名；`id_rsa` 文件名。
- **HIGH URL 特征：** `/.env`、`/.git/`、数据库转储、`wp-config.bak`、`/phpmyadmin`、`/jenkins`、`/phpinfo.php`。
- **MEDIUM URL 特征：** `/admin`、`/login`、`/swagger`、`.log`、`/backup`、`.DS_Store`。
- 摘要内容（例如摘要中命中密钥正则）只有在严重性更高时才能覆盖 URL 特征。
- 置信度：仅摘要匹配 = TENTATIVE（操作者必须访问 URL 确认；标记 detectability=medium）。

---

## 19. 针对目标的 GitHub 代码搜索 Dork —— 13 个 dork

将每个模板应用于 `{target}`（根域名主体，如 `acme`）、`{domain}`（完整根域名，如 `acme.com`），并可选地应用于 `{company}`（`Acme Corporation`）：

```
"{target}" filename:.env
"{target}" filename:.env.example
"{target}" filename:config
"{target}" AWS_ACCESS_KEY_ID
"{target}" AWS_SECRET_ACCESS_KEY
"{target}" password
"{target}" api_key
"{target}" secret
"{target}" authorization: Bearer
"{target}" filename:id_rsa
"{target}" filename:.git-credentials
"{target}" filename:wp-config.php
"@{domain}" password                        # emails + password context
```

**要求：** GitHub 个人访问令牌（任意作用域；建议使用仅具只读仓库权限的细粒度 PAT）。按令牌限流；并发上限 ≤5。

**对每条结果：**

1. 通过 GitHub Contents API 获取该文件（或相关片段）。
2. 运行密钥清单（§17）。
3. 若命中密钥 → 按清单严重性记为 `SECRET_LEAK` 发现项，证据 = 仓库 URL + 文件路径 + 匹配到的密钥（截断，仅保留最后 4 个字符）。
4. 可选：将仓库克隆到临时目录，运行 `trufflehog`/`gitleaks` 做完整历史扫描。

---
