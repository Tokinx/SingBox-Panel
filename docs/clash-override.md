# Clash.Meta YAML 覆写与占位符语法

本文档说明 SingBox Panel 中 Clash.Meta 订阅渲染的模板占位符、结构化规则与 YAML 覆写（Override）语法。覆写分为两层：

- **基础层**：兼容 Clash Party 风格的深度合并语法（`!`、`+key`、`key+`、`<...>`）
- **扩展层**：`$patches` 与 `$select`，用于按条件匹配数组项并动态提取配置字段

当前仅支持 YAML 覆写，不支持 JavaScript 覆写。

## 渲染执行顺序

订阅输出按以下固定顺序合成：

1. 收集用户已分配节点（面板节点、IPv6 节点、转发节点、外部节点），按用户个人排序与显示名处理
2. 按配置选项执行节点处理：自动补国旗（`auto_flag`，基于 128 项国家/地区规则，台湾地区使用 `🇨🇳`）、IPv4 优先（`ipv4_prefer` 写入 `ip-version: ipv4-prefer`）
3. 若未指定 `?config=<id>`（以及兼容参数 `profile`/`template`），或开启「仅节点列表」（`node_list`），或请求参数携带 `nodes=1` / `raw=1` / `target=clash-nodes`：直接输出仅含 `proxies:` 的 YAML 并跳过模板、规则与覆写
4. 根据 128 国/地区识别结果生成国家分组（关闭、`select` 手动选择或 `url-test` 自动测速）
5. 加载该配置保存的模板 YAML（为空时回退内置默认模板），注入 `proxies`，展开 `proxy-groups` 中的占位符，并追加国家分组
6. 按当前排序将结构化 **Rule Providers** 与 **自定义规则** 编译为内部覆写并合入（`RULE-SET` 与自定义规则自动保持 `MATCH` 规则位于末尾）
7. 执行用户 **YAML 覆写**的基础语法
8. 按顺序执行 YAML 覆写中的 `$patches`
9. 对最终 `proxy-groups` 再执行一次占位符展开（使 `$patches` 新增或修改的策略组也能展开 `<all>` / `<countries>` / `<xx>`）
10. 清理空对象、空数组与 `null`，输出有序、保留原生 Unicode（不转义国旗 emoji）且不自动折行的 YAML

因此，YAML 覆写始终拥有最终优先级，可覆盖模板或结构化规则生成的字段。

## 模板占位符

在模板或覆写的 `proxy-groups[].proxies` 列表中支持以下占位符：

| 占位符 | 展开内容 |
| --- | --- |
| `<all>` | 全部已渲染节点名称列表 |
| `<countries>` | 自动生成的国家/地区策略组名称列表（国家分组关闭时为空） |
| `<xx>`（两位国家/地区代码，如 `<hk>`、`<us>`、`<jp>`） | 归属于对应国家/地区的节点名称列表（国家分组关闭时为空） |

## 基础覆写语法

### 1. 普通键：深度合并

```yaml
dns:
  enable: true
  enhanced-mode: fake-ip
```

- 对象字段按 key 递归合并
- 标量字段直接覆盖

### 2. `foo!`：整段替换

```yaml
rules!:
  - MATCH,DIRECT
```

- 不做递归合并，直接整体替换 `rules`

### 3. `+foo`：数组前插

```yaml
+rules:
  - DOMAIN-SUFFIX,example.com,DIRECT
```

- 仅用于数组字段，将新元素插到原数组前面

### 4. `foo+`：数组后追加

```yaml
rules+:
  - GEOIP,private,DIRECT
```

- 仅用于数组字段，将新元素追加到原数组后面

### 5. `<...>`：转义字面键名

```yaml
<proxy-groups+>: raw-value
```

- 当目标键名本身带有 `+`、`!` 等特殊字符或为保留字（如 `<$patches>`）时，使用尖括号包裹转义

## 扩展语法：`$patches`

`$patches` 为保留顶层键，用于对数组字段执行“按条件筛选后再修改”的操作。

```yaml
$patches:
  - target: proxies
    op: merge
    match:
      name:
        includes: "| 落地"
    value:
      dialer-proxy: 前置节点
```

### Patch 字段

| 字段 | 必需 | 说明 |
| --- | --- | --- |
| `target` | 是 | 点路径，必须指向已存在的数组字段，如 `proxies`、`proxy-groups`、`dns.nameserver` |
| `op` | 是 | `merge` / `replace` / `remove` / `upsert` |
| `match` | 否 | 匹配条件；省略时命中目标数组全部元素 |
| `value` | 视操作而定 | `merge` / `replace` / `upsert` 所需的新值 |
| `position` | 否 | 仅 `upsert` 未命中插入时生效，支持 `start` / `end`（默认 `end`） |

### `op` 操作说明

- **`merge`**：将 `value` 深度合并到所有命中的对象元素（目标元素与 `value` 均须为对象）
- **`replace`**：将所有命中的数组元素整体替换为 `value`
- **`remove`**：删除所有命中的数组元素
- **`upsert`**：命中现有元素时，若 `value` 为对象则执行 `merge`，否则执行 `replace`；未命中任何元素时按 `position` 插入新元素

## `match` 条件语法

`match` 对象内的多个字段以 **AND** 关系同时校验。

- 支持点路径访问嵌套字段（如 `match.tls.sni`）
- `match.$self` 表示匹配数组元素本身（常用于字符串数组）
- 直接填写值（如 `name: 前置节点`）等价于 `equals` 精确相等

| 操作符 | 说明 |
| --- | --- |
| `equals` | 深度相等 |
| `in` | 当前值在给定数组中 |
| `notIn` | 当前值不在给定数组中 |
| `includes` | 字符串包含子串，或数组包含指定元素 |
| `notIncludes` | `includes` 的反向判断 |
| `startsWith` | 字符串前缀匹配 |
| `endsWith` | 字符串后缀匹配 |
| `regex` | 正则匹配（使用 Go RE2 引擎，不支持前瞻/后顾等零宽断言） |
| `exists` | 字段是否存在（`true` / `false`） |

## 动态提取：`$select`

`$select` 作为值对象单独出现，用于在 `$patches` 中从当前配置动态提取数组内容：

```yaml
$patches:
  - target: proxy-groups
    op: upsert
    position: start
    match:
      name: 前置节点
    value:
      name: 前置节点
      type: select
      proxies:
        $select:
          from: proxies
          field: name
          where:
            name:
              notIn:
                - DIRECT
                - REJECT
              notIncludes: "| 落地"
```

| 字段 | 必需 | 说明 |
| --- | --- | --- |
| `from` | 是 | 点路径，必须指向数组字段 |
| `field` | 否 | 提取每个命中元素的指定字段；省略时返回完整元素 |
| `where` | 否 | 与 `$patches[].match` 相同的条件语法 |

## 常用示例：链式落地代理

```yaml
$patches:
  - target: proxies
    op: merge
    match:
      name:
        includes: "| 落地"
    value:
      dialer-proxy: 前置节点
  - target: proxy-groups
    op: upsert
    position: start
    match:
      name: 前置节点
    value:
      name: 前置节点
      type: select
      proxies:
        $select:
          from: proxies
          field: name
          where:
            name:
              notIncludes: "| 落地"
```

## 限制

- `override_yaml` 最大限制为 128KB，单份配置最多 50 条启用/保存的 Rule Providers 与 200 条自定义规则
- `patch.target` 必须指向已存在的数组字段，不会自动创建缺失的父级路径
- 当处于「仅节点列表」模式时，模板、结构化规则与 YAML 覆写均不会生效（预览接口会返回警告提示）
