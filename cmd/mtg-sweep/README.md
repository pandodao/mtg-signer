# mtg-sweep

管理 MTG group 在 Mixin legacy network 上的多签 UTXO：统计、全部转出、按金额转出、撤销已签名的请求。

## 配置

和 `mtg-signer` 的配置格式一致（`dapp`、`group`），另外加 `assets`、`receiver`，以及可选的 `db`。现有的 mtg-signer 配置加上这几项就能直接用，`sign_threshold` 会被忽略。完整示例见 [config.example.yaml](config.example.yaml)。

```yaml
dapp:                     # 本节点的 keystore，必须是 group 成员
  client_id: <uuid>
  session_id: <uuid>
  private_key: <ed25519 private key>   # 或 private_key_seed
  pin_token: <pin token>               # 或 server_public_key
  pin: <pin>                           # 或 pin_seed
group:                    # 付款 MTG
  members:
    - client_id: <member uuid>
    - client_id: <member uuid>
    - client_id: <member uuid>
  threshold: 2
assets:                   # 本工具只处理这些资产
  - <asset id>
receiver:                 # 收款 MTG，只有 sweep / transfer 需要
  members:
    - client_id: <member uuid>
    - client_id: <member uuid>
  threshold: 2
```

### 数据源

默认通过 Mixin API 读 UTXO。API 不支持按资产过滤，要把 group 所有资产的 UTXO 翻一遍。

配置了 `db.dsn` 时，`unspent` 的 UTXO 改为直接查 MTG 节点数据库的 `outputs` 表（按 `asset_id` 和未花费条件过滤，见下）；`signed` 的 UTXO 仍然从 Mixin API 读。启动日志会打印当前的数据来源。

`signed` 的 UTXO 和 mtg-signer 一样，只扫最近 `--since`（默认 168h，即 7 天）内更新过的记录。从头扫在大 group 上会超过 SDK 的 10 秒超时。更早签名、一直卡着的交易，把 `--since` 调大再扫。

```yaml
db:
  dsn: "user:password@tcp(127.0.0.1:3306)/dbname"
```

- 支持三种 `outputs` 表，启动时按列名自动识别，日志会打印识别结果：
  - leaf：有 `transaction_hash`、`output_index`、`state` 列。用到 `trace_id`（utxo id）、`created_at`、`asset_id`、`amount`、`transaction_hash`、`output_index`，按 `state = 'unspent'` 过滤。
  - swapnode：迁移到 Safe 之前的 legacy 表，有 `transaction_hash`、`output_index`、`spent_by` 列，没有 `state`。用到的列同 leaf，按 `spent_by IS NULL` 过滤。swapnode 把 UTXO 分配给转账时就会写 `spent_by`，所以已分配、但还没签名或广播的 UTXO 不算在内。迁移到 Safe 之后的表（`hash`、`index` 列）存的是 Safe UTXO，不支持。
  - rings：完整的 UTXO JSON 存在 `data` 列。按 `state`、`asset_id` 过滤后解析 `data`，其中的 members / threshold 必须和配置的 `group` 一致，否则报错。`data` 里的 `state` 是同步时的快照，以 `state` 列为准。
- leaf 和 swapnode 的表里没有 members / threshold，工具默认这个库只存 `group` 的 UTXO，直接用配置里的 `group` 补上，不做校验。务必确认 dsn 指向的是这个 group 的节点库。
- 数据库的状态取决于节点的同步进度，可能比链上慢。发起请求时 Mixin API 仍会校验 UTXO 是否可用。
- 只读，用只读账号就够了。

## 命令

```shell
$ go install github.com/pandodao/mtg-signer/cmd/mtg-sweep@latest
```

用 `--config` 指定配置文件，默认 `config.yaml`。写在命令前后都可以：`mtg-sweep --config a.yaml list` 或 `mtg-sweep list --config a.yaml`。会发起请求的命令默认 dry-run，加 `--dry-run=false` 才执行。

### list

统计每个资产 `unspent` 和 `signed` 状态的 UTXO 数量和总额。

```shell
$ mtg-sweep list
$ mtg-sweep list --since 720h                      # signed 扫最近 30 天
```

### sweep

把每个资产所有 `unspent` 的 UTXO 全额转给 receiver。每笔交易最多 150 个 input，超过就拆成多笔。

```shell
$ mtg-sweep sweep                                  # 只打印计划
$ mtg-sweep sweep --dry-run=false --memo "sweep"
```

### transfer

转指定金额给 receiver，找零回到 group。从大到小选 UTXO，必须在一笔交易（150 个 input）内凑够。

```shell
$ mtg-sweep transfer --asset <asset id> --amount 1.5
$ mtg-sweep transfer --asset <asset id> --amount 1.5 --dry-run=false --memo "transfer"
```

`--asset` 必须在配置的 `assets` 里，`--amount` 最多 8 位小数。

### signed

列出 `signed` 状态（已签名、还没广播）的交易，按交易汇总转账信息：交易哈希、资产、签名时间、输入的 UTXO 数和总额、各 output 金额、收款金额、收款方、已签名的成员和门限、memo。

```shell
$ mtg-sweep signed
$ mtg-sweep signed --tx <hash>
$ mtg-sweep signed --since 720h
```

原始交易里的收款方是 ghost key，看不出是谁，收款方是通过 `CreateMultisig(sign, signed_tx)` 从多签请求里拿的，这和 mtg-signer 每轮调用的是同一个接口，不会签名。收款方如果是配置的 `receiver` 或 `group` 本身，会在后面标注出来。`--since` 同 `list`。

### cancel

撤销 `signed` 状态的多签交易（legacy API 的 `unlock`），被锁的 UTXO 回到 `unspent`。

```shell
$ mtg-sweep cancel                                 # 列出所有待处理的已签名交易
$ mtg-sweep cancel --dry-run=false                 # 全部撤销
$ mtg-sweep cancel --dry-run=false --tx <hash>     # 只撤销一笔
```

不带 `--tx` 时处理所有 signed 交易，`--since` 同 `list`。

## 签名

`sweep` / `transfer` 只用本节点的 keystore 签一次。签名数到了 `threshold` 才会广播，否则需要其他成员签同一个请求。

执行后逐笔打印交易哈希、资产、输入，以及多签请求返回的信息：request id、金额、付款方（senders）、收款方（receivers）、已签名的成员和门限、memo，最后是状态（等待其他成员签名，或者 `sent` 表示已广播）。付款方、收款方如果是配置里的 `group` 或 `receiver`，后面会标注出来，格式和 `signed` 命令一样。中途出错时，已经签名的交易也会打印出来。这个哈希可以直接用于 `cancel --tx`。
