# CF‑Workers‑DoH 增强版
> 本项目基于开源项目 [cmliu/CF‑Workers‑DoH](https://github.com/cmliu/CF‑Workers‑DoH) 二次开发，在原版基础上新增多项实用能力，一个 Cloudflare Worker 即可部署私有 DoH(DNS‑over‑HTTPS) 解析服务。

### 🆕 二次开发新增核心功能
1. **📊 数据统计大屏功能**
    - 基于 Cloudflare D1 数据库实现请求统计，统计DoH请求量、独立访客、地域分布（国家/省份/城市）
    - ECharts可视化面板：请求时序趋势、城市请求TOP排行、每日独立访客UV、请求类型占比、地区分布饼图/柱状图
    - 隐私优先：**不存储原始客户端IP、不存储查询的域名**；访客IP使用加盐SHA‑256做哈希处理，每日哈希值不同，无法跨天追踪用户；可自定义数据自动保留天数，过期自动清理旧数据
    - 访问地址：`/stats?token=你的STATS_TOKEN`；内置诊断接口 `/stats/diag?token=xxx&probe=1`，一键探测上游DoH连通性、调试环境变量配置

2. **📝 Hosts 自定义解析功能**
    - 兼容系统hosts语法，支持**精确域名**、**泛域名匹配 `*.xxx.com`**，同时支持IPv4、IPv6记录
    - 可自定义解析结果TTL，命中hosts规则直接本地返回解析结果，**不再转发上游DNS服务器**
    - 诊断接口可查看已加载的hosts规则行数，方便排查规则不生效问题
    ```hosts
    # HOSTS环境变量示例内容
    127.0.0.1  test.local
    2606:4700::1  ipv6.test.com
    192.168.1.10  *.home.internal
    ```

3. **🌐 EDNS‑Client‑Subnet（ECS）向上游DNS传递客户端网段功能**
    - 自动读取 `CF‑Connecting‑IP` 获取真实客户端IP，提取截断后的网段（默认IPv4 `/24`、IPv6 `/56`），**不会传递完整用户IP，保护隐私**
    - 自动注入到DNS报文EDNS选项，二进制POST、GET(base64url)、JSON‑DoH全部请求模式均支持
    - 可开关；支持自定义IPv4/IPv6前缀长度；如果原始请求自带ECS且声明source‑prefix=0，会尊重客户端隐私选择不覆盖
    - 帮助上游DNS返回用户就近的解析结果，优化CDN访问效果

## 🚀 部署教程
### 前置条件
1. Cloudflare账号，开启 Workers 服务
2. **可选（统计大屏必需）**：创建一个 D1 数据库，绑定到Worker，**数据库绑定变量名必须为 `DB`**

### 部署步骤
1. 新建 Worker，将本项目 `_worker.js` 完整复制粘贴到Worker编辑器中，保存部署。
2. 新增的 环境变量（按需配置）

| 环境变量 | 说明 | 默认值 |
|---|---|---|
| `HOSTS` | 自定义hosts规则文本，格式同系统hosts，支持`*.test.com` | 空 |
| `HOSTS_TTL` | hosts自定义解析结果TTL(秒) | `60` |
| `ECS` | ECS客户端子网开关；`0/false/off`关闭，其余开启 | 开启 |
| `ECS_V4` | IPv4 ECS网段前缀长度 | `24` |
| `ECS_V6` | IPv6 ECS网段前缀长度 | `56` |
| `STATS_TOKEN` | 数据大屏访问口令，设置后开启stats看板 | 空 （不填写则无法开启）|
| `STATS_PATH` | 大屏访问路径 | `stats` |
| `STATS_TITLE` | 大屏页面标题 | DoH 数据看板 |
| `STATS_KEEP_DAYS` | D1统计数据保留天数 | `90` |

> ⚠️ 开启数据统计大屏必须：
> 1. 在Cloudflare控制台创建D1数据库；
> 2. Worker设置 → D1数据库绑定，变量名称**必须填写 `DB`**，选择刚刚创建的D1实例。脚本会自动建表

3. 保存并部署，绑定自定义域名（DoH客户端必须使用HTTPS域名）

## 📖 使用说明
### 1. 数据统计看板
访问：`https://doh.example.com/stats?token=你的STATS_TOKEN`
- 查看请求统计、地域分布、UV访客、时序图表
- 时间范围可选 24 小时、7 天、30 天，每 30 秒自动刷新。
- 诊断调试接口：`https://doh.example.com/stats/diag?token=你的STATS_TOKEN&probe=1`


### 5. 自定义HOSTS配置示例（环境变量HOSTS填写内容）
```hosts
# 格式：IP 域名1 域名2，支持泛域名 *.xxx.com
127.0.0.1 localhost *.local.test
2606:4700::1 example.com
192.168.1.1 router.internal
```
## 📜 License
本项目基于原项目 MIT 协议开源。
> Original Project: [https://github.com/cmliu/CF](https://github.com/cmliu/CF)‑Workers‑DoH

---

### 目录文件结构
```
├── _worker.js      # Worker完整脚本（全部逻辑）
└── README.md       # 本说明文档
```

本文档由Ai生成
