# EmailBird

Noctalia Shell 的低占用邮件客户端插件。基于 **C 守护进程 + Luau 界面**，支持 IMAP IDLE 事件推送、POP3、SMTP 发信、通知、预览、回复和多选删除。

## 特性

- **事件驱动**：IMAP 用 `IDLE` 长连接接收新邮件；126 不支持 IDLE，改用 `NOOP` + `SEARCH UNSEEN` 按需检查。
- **多邮箱**：后台单进程管理多个账号；面板右上角 `users` 图标可新增 / 编辑 / 删除账号。
- **通知**：系统通知显示发件人和主题；声音由 Noctalia 系统通知主题播放，插件自身不再播放声音。
- **列表一致性**：服务器 `UNSEEN` 决定角标和列表未读态；多选删除支持 all / unread / sent / deleted。
- **凭据**：账号与授权码保存在 `accounts.json`；面板不回传明文密码，只回传 `passwordSet` 布尔值。

## 依赖与编译

依赖 `luajit`、`openssl`、`libcurl` 开发库和 `gcc`。

```bash
cd ~/.local/share/noctalia/plugins/emailBird/daemon
gcc -O2 -Os -o maild maild.c oauth2.c -lssl -lcrypto -lcurl
noctalia msg plugins enable local/emailbird
```

## 配置邮箱

在邮件面板点击右上角 `users` 图标进入「邮箱账号」管理，可新增 / 编辑 / 删除任意数量账号，支持删除全部账号（0 账号时停止连接并提示前往账号管理添加）。表单只填「显示名」与邮箱等参数，内部账号 ID 在新增时按邮箱本地部分自动生成（重名自动追加序号）并在编辑时保持不变；显示名留空则回退为邮箱地址。授权码留空表示保留原值；保存后写入 `accounts.json` 并自动重启后台连接。

也可直接编辑插件目录下的 `accounts.json`；仅当该文件不存在时才回退到单账号 `account.local.json`（文件存在但 `accounts` 为空——空数组编码为 `{}`——视为 0 账号，不会回退）。

```json
{
  "accounts": [
    { "id": "126", "alias": "126邮箱", "email": "you@126.com", "password": "授权码", "protocol": "imap", "preset": "126" },
    { "id": "qq", "alias": "QQ邮箱", "email": "you@qq.com", "password": "授权码", "protocol": "imap", "preset": "custom", "imap_host": "imap.qq.com", "smtp_host": "smtp.qq.com" }
  ]
}
```

账号表单支持「自动 / 自定义」及 14 个常见服务商预设（126 / 163 / Yeah / QQ / Gmail / Outlook·Hotmail / iCloud / Yahoo / 新浪 / 阿里云 / 搜狐 / 189 / Zoho / Fastmail）。选「自动」按邮箱域名匹配服务商；选具体预设或「自定义」时自动回填对应服务器与端口，也可继续手动修改。

## 行为设置

插件设置界面只保留以下全局行为项，账号相关配置已全部移至面板「邮箱账号」管理：

| 项 | 说明 |
|---|---|
| `pop3_interval` | POP3 检查间隔（分钟），对所有 POP3 账号生效 |
| `max_mails` | 列表最多显示的邮件封数 |
| `notify_body` | 通知是否显示正文摘要；关闭后只显示发件人和主题 |
| `show_when_idle` | 无未读邮件时挂件是否常驻显示 |

## 服务器预设

| 预设 | 适用域名 | IMAP | POP3 | SMTP |
|---|---|---|---|---|
| 126 | `126.com` | `imap.126.com:993` | `pop.126.com:995` | `smtp.126.com:465` |
| 163 | `163.com` | `imap.163.com:993` | `pop.163.com:995` | `smtp.163.com:465` |
| Yeah | `yeah.net` | `imap.yeah.net:993` | `pop.yeah.net:995` | `smtp.yeah.net:465` |
| QQ | `qq.com` `foxmail.com` | `imap.qq.com:993` | `pop.qq.com:995` | `smtp.qq.com:465` |
| Gmail | `gmail.com` `googlemail.com` | `imap.gmail.com:993` | `pop.gmail.com:995` | `smtp.gmail.com:465` |
| Outlook / Hotmail | `outlook.com` `hotmail.com` `live.com` `msn.com` `office365.com` `outlook.cn` | `outlook.office365.com:993` | `outlook.office365.com:995` | `smtp.office365.com:587` |
| iCloud | `icloud.com` `me.com` `mac.com` | `imap.mail.me.com:993` | 不支持 | `smtp.mail.me.com:587` |
| Yahoo | `yahoo.com` `ymail.com` `rocketmail.com` | `imap.mail.yahoo.com:993` | `pop.mail.yahoo.com:995` | `smtp.mail.yahoo.com:465` |
| 新浪 | `sina.com` `sina.cn` | `imap.sina.com:993` | `pop.sina.com:995` | `smtp.sina.com:465` |
| 阿里云 | `aliyun.com` | `imap.aliyun.com:993` | `pop3.aliyun.com:995` | `smtp.aliyun.com:465` |
| 搜狐 | `sohu.com` | `imap.sohu.com:993` | `pop.sohu.com:995` | `smtp.sohu.com:465` |
| 189 | `189.cn` | `imap.189.cn:993` | `pop.189.cn:995` | `smtp.189.cn:465` |
| Zoho | `zoho.com` | `imap.zoho.com:993` | `pop.zoho.com:995` | `smtp.zoho.com:465` |
| Fastmail | `fastmail.com` `fastmail.fm` | `imap.fastmail.com:993` | `pop.fastmail.com:995` | `smtp.fastmail.com:465` |
| custom | — | 手动填写 | 手动填写 | 手动填写 |

说明：
- IMAP/POP3 均为隐式 TLS；SMTP 端口 `465` 为隐式 TLS，`587` 自动使用 STARTTLS（Outlook / iCloud）。
- iCloud 不提供 POP3，请选择 IMAP 协议。
- 网易邮箱（126 / 163 / Yeah）要求客户端登录后发送 IMAP `ID` 命令标识自身，守护进程已自动发送，无需配置。
- Gmail、Outlook / Hotmail、iCloud、Yahoo 等通常要求开启两步验证后使用「应用专用密码」；Outlook / Hotmail 个人账号可能需要 OAuth2。

## Exchange / OAuth2

守护进程仍保留 `auth_mode`、`client_id`、`tenant_id`、`oauth_scope` 的读取和 XOAUTH2 实现，但插件设置界面和面板的 OAuth2 入口已经移除：

- 不再有全局 `protocol` / `auth_mode` / Azure 参数设置项。
- 不再有面板齿轮授权按钮。
- `accounts.json` 中手写的 OAuth2 字段仍会被守护进程读取，但插件不再提供设备码授权入口。

## 架构

```text
maild (C 守护进程)
  ├─ IMAP IDLE / NOOP + SEARCH UNSEEN
  ├─ SMTP 发信
  └─ Unix socket 命令通道
Luau service → noctalia.state → widget / panel
```

## 验证记录

- 官方清单校验：`noctalia plugins lint` 返回 `0 errors, 0 warnings`。
- Lua 四个入口 `loadfile` 语法检查通过。
- 设置界面仅保留 4 个行为项；设置键与翻译键交叉检查无重复、无缺失、无账号槽位键残留。
- 面板账号表单已去除「标识 ID」，仅保留「显示名」；新增时按邮箱本地部分自动生成内部 ID（冲突追加序号），编辑时保持原 ID，回归测试通过。
- 面板账号新增 / 编辑 / 删除与列表自动刷新回归测试全部通过（含自动 ID、重名、编辑不改 ID、删除全部账号到 0 后不回退 `account.local.json`、0 账号空态提示与重新新增恢复）。
- 左下角通知条每条只显示一次：新通知在当前面板会话内常驻（不限时），关闭后重新打开弹窗不再显示已看过的通知；仅当关闭期间或打开期间又有新通知时再次显示一次。
- 插件重载后 `maild` 单实例运行；126 / QQ 账号保持原有配置。
- 预设表 14 个服务商逐项生成配置并与面板下拉、翻译键、README 五向核对一致。
- 系统通知链路保留；插件不再持有声音设置或声音资源引用。

## 许可证

GPL-3.0。
