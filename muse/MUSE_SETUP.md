# Muse への依頼文

`<windows-tailscale-ip>` を Windows PC の Tailscale IP（`tailscale ip -4` で確認できます）に置き換えてから、以下を Muse に貼り付け、`usage.py` を添付してください。

---

Cursor・Typeless・Muse の使用量を、あなたの VM に記録して確認できるようにしたいです。

## 1. 準備

1. Tailscale に参加してください。承認リンクが出たら教えてください。
2. `~/workspace/ai-usage/` を作り、添付の `usage.py` をそこに置いてください。
3. そのフォルダで SSH 鍵を作り、公開鍵（`id_ed25519.pub` の中身）だけを教えてください。秘密鍵は外に出さないでください。

   ```
   cd ~/workspace/ai-usage
   ssh-keygen -t ed25519 -N "" -C muse -f id_ed25519
   ```

4. 同じフォルダに `config.json` を作ってください。

   ```json
   {
     "host": "<windows-tailscale-ip>",
     "user": "aiusage",
     "port": 22,
     "identity_file": "id_ed25519",
     "known_hosts": "known_hosts",
     "proxy": "auto"
   }
   ```

   `proxy` が `auto` のときは、VM の `HTTPS_PROXY` を経由して接続します。Tailscale 宛てに直接つながる環境なら `none` にしてください。

公開鍵を Windows に登録したら知らせるので、そこまで進んだら一度待ってください。

## 2. 接続確認

登録が済んだら次を実行してください。

```
cd ~/workspace/ai-usage
python3 usage.py pull
python3 usage.py report
```

Windows 側の `aiusage` は、計測結果を返すことしかできない読み取り専用のアカウントです。

## 3. 定期タスク

6 時間ごとに次を行う定期タスクを作ってください。

1. `python3 ~/workspace/ai-usage/usage.py pull`
2. あなた自身の使用量を確認し、記録する。

   ```
   python3 ~/workspace/ai-usage/usage.py record-muse --percent 20 --reset-at 2030-01-08T09:00:00+09:00 --note "追加のトークン: 0%使用済み"
   ```

   数値と日時は確認した値に置き換えてください。追加トークンなどの補足があれば `--note` に入れてください。

Windows が止まっていて `pull` が失敗しても、失敗は記録されるので、あなた自身の使用量の記録は続けてください。定期タスクの結果は、問題が続いているとき以外は通知しなくて大丈夫です。

## 4. チャットでの確認

使用量を聞かれたときに使うカスタムスキルを作ってください。

- 定期タスクと同じ手順で最新の値を取得する
- `python3 ~/workspace/ai-usage/usage.py report` の結果をもとに、各サービスの使用率、リセットまでの時間、推移を答える
- 取得に失敗しているサービスや古い値があれば、そのことも伝える

## 5. ダッシュボード

スペースに AI 使用量のダッシュボードを作ってください。

- データは `python3 ~/workspace/ai-usage/usage.py report --json --days 7` の出力を使う
  - `providers`: 各サービスの最新値と状態（`status`）
  - `series`: 指標ごとの推移（`points` に `at` と `value`）
  - `last_pull`: Windows からの最終取得結果
- 表示する内容: 各サービスの使用率、リセット日時、推移グラフ、最終取得時刻、取得エラー
- 定期タスクのたびに表示を更新する
