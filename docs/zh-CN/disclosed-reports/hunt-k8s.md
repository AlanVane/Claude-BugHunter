> 简体中文参考译本，与英文原文不一致时以英文原文为准。英文原文：[docs/disclosed-reports/hunt-k8s.md](../../disclosed-reports/hunt-k8s.md)

# hunt-k8s：模式库

> `hunt-k8s` 背后的引用公开示例。**下文引用的 18 个** 是可点击、经内容核实的 HackerOne 披露；操作者执行的方法论位于 `skills/hunt-k8s/SKILL.md`。该技能此前断言 `report_count: 13`，但本目录中没有支撑语料库；现按本目录 README 中的约定，与实际引用的内容（18）核对一致。

## 引用的公开示例

### 暴露的控制平面、仪表盘与镜像仓库

- **来源：** 平台上已支付的最高 Kubernetes 赏金：一个内部集群的 API 服务器在无授权情况下应答，导致 RCE 和凭据暴露（<https://hackerone.com/reports/455645>，$25,000）。一个暴露在互联网上的 Kubernetes Dashboard（<https://hackerone.com/reports/1418101>），一个通过明文 HTTP 暴露且无认证的 Docker Registry HTTP API v2，允许拉取与推送镜像（<https://hackerone.com/reports/347296>），以及另一个开放仓库，其镜像携带某镜像托管服务的源代码和密钥（<https://hackerone.com/reports/179103>）。
- **模式形态：** API 服务器、仪表盘和镜像仓库是进入集群的三扇门。其中任何一个在可路由地址上匿名应答就结束了：列举密钥、创建特权 pod，或读取并污染所有人拉取的镜像。
- **关键技巧：** 在无凭据情况下探测 `:6443`、`:8080` 和 `:443` 的 `/api`、`/apis` 和 `/version`；对镜像仓库探测 `:5000/v2/_catalog`。其中任何一个匿名返回 200 即是发现项：没有明确范围时不要在生产集群上进一步升级利用。

### 容器逃逸与 worker 隔离失败

- **来源：** 两个从 CI 构建 worker 逃逸并任意读取宿主机文件的漏洞，在第一次修复后又被报告了第二次（<https://hackerone.com/reports/697055>，$2,000；<https://hackerone.com/reports/694181>，$2,000）；带公开利用的经典 runc 容器逃逸 CVE（<https://hackerone.com/reports/495495>，CVE-2019-5736）；以及一个 kubelet `/logs` 文件服务器跟随 pod 创建的符号链接进入 `/var/log`，将 pod 升级为可 root 读取节点文件系统（<https://hackerone.com/reports/1036886>）。
- **模式形态：** CI/CD runner 按设计执行攻击者控制的代码；问题在于 pod 能触及什么。缺少 seccomp/AppArmor、挂载的宿主路径和旧运行时会把构建作业变成宿主机访问，而 kubelet 自身的文件服务端点则是另一条逃逸路径。
- **关键技巧：** 在 pod 内部清点运行时遗漏的东西：`/proc/1/root`、宿主挂载、节点元数据端点、`/var/run/secrets/kubernetes.io/serviceaccount` 处的 service account 令牌，以及 kubelet 暴露的任何文件服务端点。令牌的权限通常才是真正的漏洞。

### 集群组件中的认证与策略绕过

- **来源：** Kubernetes 的 AWS IAM Authenticator 中的校验绕过（<https://hackerone.com/reports/1580493>，$2,500），cloud-controller-manager 中的半盲 SSRF 升级为完整 SSRF（<https://hackerone.com/reports/776017>，$5,000），在云 VPC CNI 下已完成 pod 仍接收流量的 NetworkPolicy 绕过（<https://hackerone.com/reports/3328291>），以及通过指标标签基数耗尽造成的未认证 kubelet 拒绝服务（<https://hackerone.com/reports/774896>）。
- **模式形态：** 控制平面的可插拔边缘（认证器、云控制器、CNI 策略引擎、kubelet 的指标服务器）各自重新实现了某项安全决策，而每一项都可能被绕过。
- **关键技巧：** 对比策略所说的内容与数据路径实际做的事情：在校验边界构造令牌，通过控制器自身的请求触达云元数据，测试策略是否适用于所有生命周期状态的 pod 而不仅是 Running，并把未认证的指标端点视为低成本的可用性发现项。

### Ingress-nginx 作为攻击面

- **来源：** 通过 `permanent-redirect` 注解的代码注入（<https://hackerone.com/reports/2039464>，$2,500），仅持有受限权限的主体通过自定义片段注解获取 service-account 令牌和密钥（<https://hackerone.com/reports/1249583>），基于 `<public>..%2F<protected>` 路径冲突的认证绕过（<https://hackerone.com/reports/1357948>），以及在多租户集群中获准创建 ingress 的租户进行的路径参数注入（<https://hackerone.com/reports/2701701>）。
- **模式形态：** Ingress-nginx 将注解变成 nginx 配置。租户可设置的任何注解都是配置注入原语，而 ingress 自身的 service account 通常权限过大。
- **关键技巧：** 枚举准入控制器允许哪些注解，然后向那些会通过字符串拼接进入指令的注解注入。ingress 与后端应用之间的路径规范化不匹配（`..%2F`）可绕过按路径的认证。

### GitOps 与发布工具链

- **来源：** Argo CD 中的一个 CSRF 通过其自身的 GitOps 流水线攻陷整个集群（<https://hackerone.com/reports/2326194>，$4,660，CVE-2024-22424），以及 Kubernetes release-sdk 中的 git 参数注入（<https://hackerone.com/reports/1763704>，$100）。
- **模式形态：** 部署到集群的流水线本身就是集群攻击面的一部分；GitOps UI 中的浏览器级漏洞或发布工具中的 shell 调用，比任何 pod 利用都更快到达生产环境。
- **关键技巧：** 把 CD 系统当作皇冠上的宝石：审计其会话/CSRF 态势，以及每一处将用户输入传给 git 或 shell 的地方。
