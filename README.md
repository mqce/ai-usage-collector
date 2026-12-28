# AI 使用量コレクター（Windows 用）

Cursor と Typeless の使用量を毎時計測し、`C:\ProgramData\ai-usage\snapshots.jsonl` に保存します。
Muse が Tailscale 経由の SSH でこのファイルを取得し、Muse の VM に履歴を残します。
Windows 側には直近 7 日分だけを保持します。

## ファイル

- `collect.py`: 計測スクリプト
- `install-schedule.ps1`: 毎時とログオン時に実行するタスクを登録
- `setup-ssh.ps1`: Muse 用の読み取り専用 SSH 受け口を設定
- `muse/usage.py`: Muse の VM で動かす取得・記録・集計スクリプト
- `muse/MUSE_SETUP.md`: Muse に渡す依頼文
- `collector.log`: 実行時に作られるログ

## 計測

```
python collect.py --self-test
python collect.py --dry-run
python collect.py
```

定期実行は PowerShell で登録します。

```
powershell -ExecutionPolicy Bypass -File install-schedule.ps1
```

## Typeless

Typeless の使用量は、デバッグポート（`--remote-debugging-port=9333`）付きで起動した Typeless から読み取ります。
`collect.py` は Typeless の自動起動設定にこのフラグを付けます。Typeless の更新で外れた場合も、次回の実行で付け直します。

フラグなしで起動している場合は、タスクトレイから Typeless を終了して次を実行してください。

```
python collect.py --probe-typeless-cdp --launch
```

自動取得できないときの予備として、`typeless-manual.example.json` を参考に `typeless-manual.json` を置くと、その値を使います。

## Cursor

Cursor のログイン情報をこの PC の中で読み、cursor.com と api2.cursor.sh にだけ送ります。
暗号化されたトークンの復号には `cryptography` が必要です。

```
pip install cryptography
```

取得できないときは `python collect.py --debug-cursor` で診断できます。トークン自体は表示されません。
Cursor を長時間起動していないとトークンの期限が切れることがあります。その場合は Cursor を起動してください。

手動で設定する場合は、ブラウザで cursor.com のダッシュボードを開き、Cookie `WorkosCursorSessionToken` の値を `cursor-cookie.txt` に保存します。

## SSH の受け口

OpenSSH Server を導入したうえで、管理者の PowerShell で実行します。
未導入の場合は Windows の機能として導入を試みます。

```
powershell -ExecutionPolicy Bypass -File setup-ssh.ps1
powershell -ExecutionPolicy Bypass -File setup-ssh.ps1 -PublicKey "ssh-ed25519 AAAA... muse"
```

- 22 番ポートは Tailscale のアドレス範囲（`100.64.0.0/10`）からのみ受け付けます。
- ログインできるのは標準ユーザー `aiusage` だけで、公開鍵認証のみです。
- 接続すると `snapshots.jsonl` の内容だけが返ります。
- 公開鍵は `C:\ProgramData\ssh\aiusage_authorized_keys` に保存されます。

## Muse 側

`muse/MUSE_SETUP.md` の内容と `muse/usage.py` を Muse に渡してください。
Muse から受け取った公開鍵を `setup-ssh.ps1 -PublicKey` で登録します。

## 安全メモ

- `snapshots.jsonl` には使用量の数値と取得状態だけが入り、認証情報は入りません。
- Typeless のデバッグポートはこの PC の中からのみ接続できますが、PC 内の他のアプリからも Typeless を操作できる状態になります。
- Grok Bot の取得は非公開のエンドポイントを使っています。失敗しても他の計測は続きます。
