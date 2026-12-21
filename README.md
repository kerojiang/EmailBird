# EmailBird

Noctalia Shell 的低占用邮件客户端插件。基于 **C 守护进程 + Luau 界面**，支持 IMAP IDLE 事件推送、POP3、SMTP 发信、附件收发、通知、预览、回复、新建邮件和多选删除。

## 特性

- **事件驱动**：IMAP 用 `IDLE` 长连接接收新邮件；126 等不支持 IDLE 的账号每 30 秒用 `NOOP` 检查 `EXISTS` 增量，有新邮件时推送并刷新 `SEARCH UNSEEN` 未读数。
- **多邮箱**：后台单进程管理多个账号；面板右上角 `users` 图标可新增 / 编辑 / 删除账号。
- **新建邮件**：面板右上角刷新按钮旁的 `pencil-plus` 图标打开撰写页，可选择发件账号（多账号胶囊）、填写收件人 / 主题 / 多行正文并发送；收件人与正文必填（缺失时在通知条提示且不发送），无账号时提示先添加账号，发送成功后写入「已发送」列表并返回列表页。
- **附件**：详情页列出收到的附件（名称、大小、MIME 类型），点「打开」按需从服务器拉取并保存到插件数据目录 `attachments/` 后交由系统默认程序打开，点「目录」保存并打开所在文件夹；正文为空但有附件时显示「（无正文）」并保留附件区。新建邮件与回复页可点「添加附件」在面板内浏览目录并多选文件（单个 ≤10MB、总计 ≤20MB、最多 10 个，发送前校验），随信以 `multipart/mixed` + Base64 发送；中文文件名按 RFC 2231 编码、中文主题按 RFC 2047 编码；已发送归档保留附件记录，可在详情页直接再次打开源文件。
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

## POP3 支持

POP3 账号（`protocol = "pop3"`）使用 `pop3_host` / `pop3_port`（默认 995，隐式 TLS），按 `pop3_interval` 分钟定时检查新邮件，并通过 `UIDL` 快照增量触发新邮件通知；SMTP 发信、回复、新建邮件与 IMAP 账号共用同一路径。

- **列表与正文**：列表用 `TOP n 0`（服务器不支持时自动降级 `RETR`）提取并 MIME 解码主题/发件人；打开邮件后对 `RETR` 返回的原始 RFC822 做与 IMAP 相同的 MIME/HTML 解码、空白清理和图片链接提取，不再显示信头、boundary 或 base64 原文。
- **稳定 UIDL**：列表每条带 `key`（服务器 UIDL）。读取和删除优先用 `key` 重新解析当前消息序号，删除后服务端序号重排也不会读错/删错；`DELE` 失败或消息不存在时命令返回错误且不发 `deleted` 事件，只有 `QUIT` 提交成功后才从列表移除并提示已删除。
- **已读与归档**：RFC 1939 没有服务器已读标志、`\Sent` / `\Trash` 文件夹和未读检索。`mark_read` 返回成功并沿用本地已读记录（`readKeys` 以 UIDL 为键，序号重排后仍有效）；未读数与角标由列表 + 本地已读推导；已发送 / 已删除作为本地归档保存在数据目录 `local-state.json`，服务热重载或重启后恢复。
- **状态点**：`pop3_mode` 视为在线状态，栏挂件与面板顶部状态点均显示绿色。
- **配置热更新**：`pop3_host`、`pop3_port`、`pop3_interval` 纳入配置签名，修改后会重启后台守护进程使新参数立即生效。

## 架构

```text
maild (C 守护进程)
  ├─ IMAP IDLE（支持 IDLE 的账号）/ NOOP 30s 轮询（无 IDLE 账号）+ SEARCH UNSEEN
  ├─ POP3 定时检查（UIDL 增量）+ MIME/HTML 解码 + 稳定 UIDL 读写删
  ├─ MIME 递归解析（正文 / 内嵌图片 / 附件元数据与按需解码保存）
  ├─ SMTP 发信（纯文本 / multipart 附件、RFC 2047 主题、RFC 2231 文件名）
  └─ Unix socket 命令通道
Luau service → noctalia.state → widget / panel
```

## 验证记录

- 官方清单校验：`noctalia plugins lint` 返回 `0 errors, 0 warnings`。
- Lua 四个入口 `loadfile` 语法检查通过。
- 设置界面仅保留 4 个行为项；设置键与翻译键交叉检查无重复、无缺失、无账号槽位键残留。
- 面板账号表单已去除「标识 ID」，仅保留「显示名」；新增时按邮箱本地部分自动生成内部 ID（冲突追加序号），编辑时保持原 ID，回归测试通过。
- 面板账号新增 / 编辑 / 删除与列表自动刷新回归测试全部通过（含自动 ID、重名、编辑不改 ID、删除全部账号到 0 后不回退 `account.local.json`、0 账号空态提示与重新新增恢复）。
- 邮件详情滚动位置修复：列表/详情 `ui.scroll` 使用独立 key，详情 key 每次新打开邮件递增（同封邮件正文更新时保持不变），换邮件后正文从顶部显示；回归测试覆盖列表固定 key、详情独立 key、同邮件重渲染 key 不变、换邮件 key 变化、重开面板再打开 key 变化（124/124 通过），宿主 reconciler 按 `(type,key)` 重建不同 key 的 ScrollView。
- 邮件正文空白清理：`daemon/maild.c` 的 `html_to_text()` 按 HTML 排版规则折叠源空白（连续空格/换行/缩进折叠为单空格，块级标签换行/空行），新增 `normalize_body_text()` 统一去除每行首尾空白（含 `&nbsp;`/UTF-8 NBSP）、压缩行内连续空白、连续空行折叠为一个、去掉首尾空行；`extract_mail_body()` 出口统一规范化（HTML 与纯文本均生效，纯文本保留原有换行）。真实邮件实测：网易安全通知 1024 行→55 行、阿里云到期提醒 152 行→37 行、JetBrains 邮件 32 行→23 行，均无行首/行尾空白与连续空行；单测 `test_body_text` 5/5 通过。
- 新建邮件功能：面板刷新按钮后紧邻增加 `pencil-plus` 图标（tooltip「新建邮件」），点击进入 `compose` 视图（发件账号胶囊 + 收件人 / 主题 / 多行正文 + 发送）；`service.luau` 新增 `compose` 动作校验收件人/正文、缺失账号回退首个账号或拦截，复用 daemon `reply`（SMTP）发送并记录 `sentMails`（含所选账号 alias/email）。回归测试 145/145 通过（覆盖按钮位置、双账号切换、缺收件人/正文拦截、请求字段、发送成功入已发送列表、再次新建输入框重置、发送失败保持撰写页、无账号拦截）；126 实际 SMTP 发信并经同步确认新邮件到达后已清理测试邮件。
- 左下角通知条每条只显示一次：新通知在当前面板会话内常驻（不限时），关闭后重新打开弹窗不再显示已看过的通知；仅当关闭期间或打开期间又有新通知时再次显示一次。
- POP3 全流程修复与验证：`daemon/maild.c` 复用 `extract_mail_body_msg()` / `extract_image_urls_msg()` 解析 POP3 `RETR` 原始 RFC822（消除双重转义、显示可读正文并发送 `mail_images`）；新增 `pop3_find_msgnum()` 按请求中的稳定 `key`（UIDL）解析当前序号，读取/删除不再因 `DELE` 后序号重排而读错/删错，`DELE` 失败或消息不存在返回 `{"ok":false}` 且不发 `deleted`；`mark_read` 返回成功并发送 `marked_read`；`service.luau` 的 `configSignature` 纳入 `pop3_host`/`pop3_port`/`pop3_interval`，`publishAccounts` 暴露 POP3 主机端口；POP3 未读由列表 + 本地 UIDL `readKeys` 推导并同步角标，已发送/已删除归档及已读记录持久化到 `local-state.json`；`widget.luau` / `panel.luau` 的 `pop3_mode` 显示绿色状态点。验证：隔离 Mock POP3 + Mock SMTP + 真实 `maild`/`service.luau` 端到端 67/67（含 UIDL 重排后读/删、过期删除失败不假报成功、服务重载后状态恢复）、正文/图片解析单测 9/9、账号/面板回归 147/147、挂件 10/10、设置与配置签名 14/14、`noctalia plugins lint` 0 errors / 0 warnings。
- 附件收发与面板联动：`daemon/maild.c` 改为递归 MIME 解析（`mime_walk` depth ≤ 12，text/plain 优先、text/html 回退，CID 内嵌图不列为附件，附件判定覆盖 `Content-Disposition: attachment`、带文件名附件、非文本/图片二进制；支持 RFC 2047 与 RFC 2231 `filename*=` 文件名解码），新增 `mail_attachments` 事件与 `attachment` 命令（IMAP 按 UID、POP3 按稳定 UIDL 拉取并解码写入指定路径）；SMTP 改为 `multipart/mixed` + Base64（按 76 列输出）、逐行 CRLF 与 dot-stuffing、DATA 响应须 2xx，并新增 RFC 2047 主题编码，同时修复 `decode_numeric_entities()` 空输出未终止导致空正文返回未初始化内存的问题。`service.luau` 处理附件事件、`open_attachment`/`save_attachment` 保存并调用宿主 `noctalia.openPath`/`revealPath`，`compose`/`reply` 校验附件并传给 daemon，归档记录附件；`panel.luau` 详情页附件区、新建/回复附件区与面板内文件选择器（`listDir`/`fileInfo`，目录优先排序、多选、限制提示、重名附件自动加序号前缀防覆盖、文件名净化防目录穿越）；`lib/common.luau` 新增 `formatSize()` / `safeFilename()`。验证：C 附件解析单测 13/13、真实邮件解析（长城.zip 4,043,165B 与 敏感词库.jpg 356,040B 解码文件头 `PK`）、正文/图片单测 9/9、附件面板/服务回归 78/78、真实 126 服务回归 46/46、真实 126 附件端到端 20/20（含空正文邮件读取、附件保存、带附件发信、新邮件到达、接收附件下载比对与清理）、POP3 集成 67/67；真实 126↔QQ 双向发送带中文文件名附件（53B 文本 + 102,417B 二进制）与 15,168B 长正文逐字节一致，原始邮件解码与 daemon 下载哈希相同；测试邮件已从 126 INBOX 144 封 / UNSEEN 0、已发送 19 封及 QQ 对应测试邮件中清理。
- 插件重载后 `maild` 单实例运行；126 / QQ 账号保持原有配置。
- 126 无 IDLE 账号恢复 30s 后台轮询并修复 `EXISTS` 解析：`parse_exists_line()` 严格匹配 `* <n> EXISTS`，避免 `* 1 RECENT` 覆盖真实计数；实测 baseline 由错误值 1 恢复为 143，未读数 1；QQ→126 发信后不触发任何 `sync`，约 30~40 秒内后台自动产生 `new_mail(144)` 与 `unread_count(2)`，随后列表确认新邮件、删除并清理测试邮件。
- 预设表 14 个服务商逐项生成配置并与面板下拉、翻译键、README 五向核对一致。
- 系统通知链路保留；插件不再持有声音设置或声音资源引用。

## 许可证

GPL-3.0。
