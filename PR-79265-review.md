# PR レビュー

**対象 PR:** [Anonymous: Add configurable device limit](https://github.com/grafana/grafana/pull/79265)

---

## 1. 問題点一覧

| # | 箇所 | 内容 | 重大度 | 検出元 |
|---|---|---|---|---|
| 1 | `anonstore/database.go` `CreateOrUpdateDevice` | カウント → 判定 → インサートが同一トランザクション・同一ロック下で行われていない典型的な TOCTOU 競合。上限付近で複数リクエストが同時に来ると上限を超過しうる | **High** | 自分 |
| 2 | `anonimpl/client.go` `Authenticate` | デバイスタグ付けが非同期 goroutine から同期呼び出しに変わり、匿名アクセスのたびに DB に COUNT/INSERT が走る。ホットパスのレイテンシ増加 | **High** | 自分 → AI に裏取り |
| 3 | `anonstore/database.go` | 上限到達時に `updateDevice` にフォールバックし、該当デバイスが見つからないと `ErrDeviceLimitReached` を返す。実際の原因は「既存デバイスが窓内に無い」なのでエラー名が実態と一致せず、運用時のトラブルシュートを誤らせる | Medium | AI |
| 4 | `setting.go` `AnonymousDeviceLimit` | 負値バリデーションが無い（`MustInt64(0)`）。負値が設定された場合の挙動が未定義。`0 = 無制限` というセマンティクスもコメントやドキュメントが無いと誤解されやすい | Medium | 自分 |
| 5 | `frontendsettings.go` / `config.ts` | 匿名デバイス上限値を未認証フロントエンドに露出している。攻撃者から見ると「残り何台埋めれば正規ユーザーをブロックできるか」のヒントになりうる。機能的に必要ないなら値そのものは露出せず、`limited: boolean` 等に抽象化すべき | Medium | AI |
| 6 | セキュリティ設計 | 匿名デバイスは Cookie ベースで識別子を使い回すため、攻撃者が識別子をローテーションするだけで簡単に上限を埋められる。結果として**正規の匿名ユーザーを排除する DoS** が成立する。本 PR はこのリスクに対する緩和策（IP あたりレート制限、上限到達時の挙動オプション等）を持たない | **High** | 自分 |
| 7 | `anonstore/database.go` `anonymousDeviceExpiration = 30 * 24 * time.Hour` | 窓幅がハードコード。PR 説明では "Active users" 定義に合わせたと書かれているが、運用によってはカスタマイズしたいはず。設定化するか、最低限定数の根拠をコメントで残すべき | Low | AI |
| 8 | `impl_test.go` / `database_test.go` | 上限到達時の「並行挿入で上限を超えないこと」を検証するテストが無い。#1 の競合が CI で検出できない | Medium | 自分 |
| 9 | `ErrDeviceLimitReached` | `fmt.Errorf` で生成されており `errors.Is` 判定のためだけに使われている。プロジェクトの他エラーと形式が揃っているか要確認（`errutil` を使うのが Grafana の流儀） | Low | AI |
| 10 | `ProvideAnonymousDeviceService` シグネチャ変更 | `anonStore` を受け取る形から `sqlStore db.DB` を受け取る形に変更。Wire 依存を使っている下流コードの呼び出し互換性に影響する破壊的変更。リリースノート記載が必須 | Low | 自分 |

---

## 2. 修正提案

### #1 および #8：TOCTOU 競合

`count + insert` はトランザクション内で行うか、`INSERT ... WHERE (SELECT COUNT ...) < limit` のような単文に畳む必要がある。Grafana は xorm ベースなので次のイメージ：

```go
// database.go
func (s *AnonDBStore) CreateOrUpdateDevice(ctx context.Context, device *Device) error {
    return s.sqlStore.WithTransactionalDbSession(ctx, func(sess *db.Session) error {
        if s.deviceLimit > 0 {
            // 同一トランザクション内で countActive → decide を行う
            count, err := sess.Where("updated_at >= ?", time.Now().Add(-anonymousDeviceExpiration)).
                Count(&Device{})
            if err != nil {
                return err
            }
            if count >= s.deviceLimit {
                // 既存デバイスのみ更新を試みる
                return s.updateDeviceTx(sess, device)
            }
        }
        // INSERT OR UPDATE
        return s.upsertTx(sess, device)
    })
}
```

さらに `impl_test.go` に **並行挿入テスト**を追加：

```go
func TestCreateOrUpdateDevice_ConcurrentInserts_DoesNotExceedLimit(t *testing.T) {
    store := newTestStore(t, /*limit=*/ 5)
    var wg sync.WaitGroup
    for i := 0; i < 50; i++ {
        i := i
        wg.Add(1)
        go func() {
            defer wg.Done()
            _ = store.CreateOrUpdateDevice(ctx, &Device{DeviceID: fmt.Sprintf("d-%d", i)})
        }()
    }
    wg.Wait()
    n, _ := store.CountActiveDevices(ctx)
    require.LessOrEqual(t, n, int64(5))
}
```

### #2：ホットパス同期化によるレイテンシ増加

最低限 `CountActiveDevices` の結果を **短 TTL（例：1 分）でメモリキャッシュ**し、カウント DB アクセスをリクエストごとに走らせない。キャッシュを挟むと厳密な上限ではなくなるが、本機能は統計的な上限で十分であるべき（#6 の DoS 観点からも「ちょうど N」には意味が薄い）。

```go
type AnonDBStore struct {
    // ...
    activeCount atomic.Int64
    lastCountAt atomic.Int64 // unix nano
}

func (s *AnonDBStore) cachedActiveCount(ctx context.Context) (int64, error) {
    if time.Since(time.Unix(0, s.lastCountAt.Load())) < time.Minute {
        return s.activeCount.Load(), nil
    }
    n, err := s.countActive(ctx)
    if err != nil {
        return 0, err
    }
    s.activeCount.Store(n)
    s.lastCountAt.Store(time.Now().UnixNano())
    return n, nil
}
```

### #3：`ErrDeviceLimitReached` の誤用

`updateDevice` が「既存デバイスが窓内に無い」で失敗したときは別エラーにする：

```go
var (
    ErrDeviceLimitReached = errutil.TooManyRequests("anon.deviceLimitReached")
    ErrDeviceNotFound     = errutil.NotFound("anon.deviceNotFound")
)
```

呼び出し側で `errors.Is(err, ErrDeviceNotFound)` のとき初めて「上限到達のため拒否」という最終エラーに昇格させる。

### #4：設定バリデーション

```go
limit := anonSection.Key("device_limit").MustInt64(0)
if limit < 0 {
    s.log.Warn("auth.anonymous.device_limit must be >= 0, ignoring", "value", limit)
    limit = 0
}
// 0 = unlimited であることをコメントに明記
cfg.AnonymousDeviceLimit = limit // 0 means unlimited
```

### #5：フロントエンドへの露出

本当に値自体を UI で使っていないなら、DTO には bool だけ渡す：

```ts
// config.ts
anonymousDeviceLimitReached?: boolean; // 具体値は露出しない
```

### #6：DoS 緩和

本 PR の責務を超えるが、少なくとも以下のいずれかを**同時に**導入すべき：

- IP または `X-Forwarded-For` 単位のレート制限（既存の `ratelimiter` ミドルウェアを流用）
- 上限到達時に「古いデバイスを LRU で追い出す」オプション（`device_limit_policy = reject | evict_oldest`）
- `device_limit` を設定したときに `warn` ログで DoS リスクを注意喚起

---

## 3. 使用した AI ツール

| ツール | 用途 | 選定理由 |
|---|---|---|
| **Claude Code (Opus 4.6)** | PR 本文・差分取得、コード品質・セキュリティ・並行性・パフォーマンスの観点からのレビュー | `Claude` でパブリックな GitHub URL から差分本文を取得でき、コード読解と自然言語まとめを 1 ツールで完結できるため。エージェント形式なので「差分取得 → 論点抽出 → 修正案生成」を連続実行させやすい。 |

**出力を安定させるための工夫**

- **役割と観点を明示**：「セキュリティ / 並行性 / パフォーマンス / API 後方互換性 / 設定の使いやすさ / テスト網羅性」という観点リストを最初に渡し、観点ごとに分けて出力させた。観点を固定することで実行のたびに抜け漏れがブレにくくなる。
- **「箇所・内容・重大度・修正案」のテンプレートを先に指定**：フォーマットを決めてから論点抽出させると、要約に流れず具体箇所を指し示す出力になりやすい。
- **AI の主張を裏取りするループ**：AI が「◯◯に競合状態がある」と言ったら、該当箇所の生 diff を再取得して自分の目で確認する。AI が存在しない関数名を挙げることがあるため、最終的な指摘はすべて原文で一次確認した。
- **肯定的な結論を最初に書かせない**：「まず問題点だけ全部挙げてから、最後に総合判断を書け」という順序を指定。先に結論を書かせると以降の論点が結論に引きずられて甘くなる。

---

## 4. 「自分で気づいた問題」と「AI に指摘させた問題」

| 自分で気づいた | AI（Claude Opus 4.6）に指摘させた |
|---|---|
| #1 TOCTOU 競合 | #3 `ErrDeviceLimitReached` のセマンティクス汚染 |
| #2 同期化によるホットパスレイテンシ | #5 フロントエンドへの上限値露出 |
| #4 設定値の負値バリデーション欠如 | #7 30 日ハードコード |
| #6 DoS 攻撃面の拡大 | #9 `errutil` 非使用の可能性 |
| #8 並行テスト欠如 | |
| #10 Wire シグネチャ破壊的変更 | |


---

## 5. マージ判断

**判断：このままではマージ不可（要修正）**

**理由：**

1. **#1 の TOCTOU は機能要件そのものを破る**。「上限」を謳っておきながら並行リクエストで上限を超えられるなら、機能の信頼性保証が成立しない。これだけでマージブロック相当。
2. **#2 のホットパス同期化は性能リグレッション**。匿名アクセスが多い公開ダッシュボードを運用するユーザー（Grafana の主要ユースケース）で、1 リクエストごとに COUNT クエリが走るのは許容しにくい。既存の非同期 goroutine 実装を捨てた理由が PR 本文から読み取れず、少なくとも設計意図のコメントが要る。
3. **#6 の DoS は機能の存在意義を反転させる**。「匿名利用の乱用を防ぐ」ための機能が「匿名利用を攻撃者が簡単に封殺できる」手段にもなる。最低限、管理者に対する明確な警告ログとドキュメントでの注意喚起が必要。
4. #3 / #4 / #5 は品質の問題で、マージは可能だが別途修正したい。
5. #10 は Wire 配線の破壊的変更なので、CHANGELOG / upgrade notes への記載がセット。

**総括：** 機能の方向性は妥当で設定項目としても理にかなっているが、実装レベルで「上限保証の破綻」「ホットパスの性能劣化」「DoS 面の拡大」という 3 つのクリティカル論点が残っており、現状ではマージ不可と判断する。
