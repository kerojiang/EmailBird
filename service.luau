--!nonstrict
-- EmailBird 后台服务：启动 C 守护进程，解析事件流，发通知/声音，处理面板命令。
-- 架构：daemon(maild) --stdout 行JSON--> runStream --> state --> widget/panel
--        panel --ACTION_KEY--> service --unix socket 命令--> daemon

local common = require("./lib/common.luau")

local STATE_KEY  = common.STATE_KEY
local ACTION_KEY = common.ACTION_KEY

local view = common.defaultView()

local dataDir
local configPath
local socketPath
local daemonPath
local daemonStarted = false
local daemonReady = false
local daemonGeneration = 0
local lastNotifyMs = 0
local pendingMailInfo = {}
local lastConfigSignature = ""

-- ---------------- 工具函数 ----------------

local function nowMs()
    return noctalia.nowMs and noctalia.nowMs() or (os.time() * 1000)
end

local function log(msg)
    if noctalia.log then noctalia.log("[emailbird] " .. tostring(msg)) end
end

local function publish()
    noctalia.state.set(STATE_KEY, common.copy(view))
end

local function notice(msg)
    view.lastNotice = msg
    view.noticeSeq = view.noticeSeq + 1
    publish()
end

local function shellQuote(value)
    return "'" .. tostring(value):gsub("'", "'\\''") .. "'"
end

-- ---------------- 配置读取 ----------------
-- 新邮件声音由 Noctalia 通知系统随 noctalia.notify 自动播放，
-- 插件不再单独 load/play 声音（sound.load 运行时被拒，且会重复发声）。


function getConfigBool(key, default)
    local v = noctalia.getConfig(key)
    if v == nil then return default end
    if type(v) == "boolean" then return v end
    return v == true or v == 1 or v == "true"
end

local function getConfigInt(key, default)
    local v = noctalia.getConfig(key)
    local n = tonumber(v)
    return n or default
end

-- 预设“自动”按邮箱域名推断；未知域名落到 custom，避免误用其他服务商服务器。
local DOMAIN_PRESETS = {
    ["126.com"] = "126",
    ["163.com"] = "163",
    ["yeah.net"] = "yeah",
    ["qq.com"] = "qq", ["foxmail.com"] = "qq",
    ["gmail.com"] = "gmail", ["googlemail.com"] = "gmail",
    ["outlook.com"] = "outlook", ["hotmail.com"] = "outlook", ["live.com"] = "outlook",
    ["msn.com"] = "outlook", ["office365.com"] = "outlook", ["outlook.cn"] = "outlook",
    ["icloud.com"] = "icloud", ["me.com"] = "icloud", ["mac.com"] = "icloud",
    ["yahoo.com"] = "yahoo", ["ymail.com"] = "yahoo", ["rocketmail.com"] = "yahoo",
    ["sina.com"] = "sina", ["sina.cn"] = "sina",
    ["aliyun.com"] = "aliyun",
    ["sohu.com"] = "sohu",
    ["189.cn"] = "189",
    ["zoho.com"] = "zoho",
    ["fastmail.com"] = "fastmail", ["fastmail.fm"] = "fastmail",
}
local function inferPreset(email)
    local domain = tostring(email or ""):match("@([^@]+)$")
    domain = domain and domain:lower() or ""
    return DOMAIN_PRESETS[domain] or "custom"
end

-- 读取本地凭据文件（600 权限）。
-- 多账号时读 accounts.json 的 accounts 数组；不存在则回退单账号 account.local.json。
local function readPluginFile(filename)
    local raw
    local pluginDir = noctalia.pluginDir and noctalia.pluginDir() or nil
    if pluginDir and pluginDir ~= "" then
        raw = noctalia.readFile(pluginDir .. "/" .. filename)
    end
    if not raw or raw == "" then raw = noctalia.readFile(filename) end
    if not raw or raw == "" then return nil end
    local decoded = noctalia.json.decode(raw)
    if type(decoded) ~= "table" then return nil end
    return decoded
end

local function readAccountFile()
    return readPluginFile("account.local.json") or {}
end

-- accounts.json 存在即为唯一真源：accounts 为空数组也是合法状态（允许删除全部
-- 账号），此时不回退 account.local.json，否则被删光的旧单账号会"复活"。
local function readBaseAccounts()
    local multi = readPluginFile("accounts.json")
    if multi and type(multi.accounts) == "table" then
        local list = multi.accounts
        if next(list) == nil then return {} end
        return list
    end
    local single = readAccountFile()
    if next(single) == nil then return {} end
    return { single }
end

-- 返回账号数组：唯一来源为 accounts.json，不存在时回退单账号 account.local.json。
local function readAccounts()
    return readBaseAccounts()
end

-- 服务器预设。IMAP/POP3 均为 993/995 隐式 TLS；SMTP 465 为隐式 TLS，
-- 587 走 STARTTLS（daemon 按端口自动选择）。iCloud 不提供 POP3，故 pop3 留空。
local PRESETS = {
    ["126"] = { imap = "imap.126.com", imap_port = 993,
                pop3 = "pop.126.com", pop3_port = 995,
                smtp = "smtp.126.com", smtp_port = 465 },
    ["163"] = { imap = "imap.163.com", imap_port = 993,
                pop3 = "pop.163.com", pop3_port = 995,
                smtp = "smtp.163.com", smtp_port = 465 },
    yeah = { imap = "imap.yeah.net", imap_port = 993,
             pop3 = "pop.yeah.net", pop3_port = 995,
             smtp = "smtp.yeah.net", smtp_port = 465 },
    qq = { imap = "imap.qq.com", imap_port = 993,
           pop3 = "pop.qq.com", pop3_port = 995,
           smtp = "smtp.qq.com", smtp_port = 465 },
    gmail = { imap = "imap.gmail.com", imap_port = 993,
              pop3 = "pop.gmail.com", pop3_port = 995,
              smtp = "smtp.gmail.com", smtp_port = 465 },
    outlook = { imap = "outlook.office365.com", imap_port = 993,
                pop3 = "outlook.office365.com", pop3_port = 995,
                smtp = "smtp.office365.com", smtp_port = 587 },
    icloud = { imap = "imap.mail.me.com", imap_port = 993,
               pop3 = "", pop3_port = 995,
               smtp = "smtp.mail.me.com", smtp_port = 587 },
    yahoo = { imap = "imap.mail.yahoo.com", imap_port = 993,
              pop3 = "pop.mail.yahoo.com", pop3_port = 995,
              smtp = "smtp.mail.yahoo.com", smtp_port = 465 },
    sina = { imap = "imap.sina.com", imap_port = 993,
             pop3 = "pop.sina.com", pop3_port = 995,
             smtp = "smtp.sina.com", smtp_port = 465 },
    aliyun = { imap = "imap.aliyun.com", imap_port = 993,
               pop3 = "pop3.aliyun.com", pop3_port = 995,
               smtp = "smtp.aliyun.com", smtp_port = 465 },
    sohu = { imap = "imap.sohu.com", imap_port = 993,
             pop3 = "pop.sohu.com", pop3_port = 995,
             smtp = "smtp.sohu.com", smtp_port = 465 },
    ["189"] = { imap = "imap.189.cn", imap_port = 993,
                pop3 = "pop.189.cn", pop3_port = 995,
                smtp = "smtp.189.cn", smtp_port = 465 },
    zoho = { imap = "imap.zoho.com", imap_port = 993,
             pop3 = "pop.zoho.com", pop3_port = 995,
             smtp = "smtp.zoho.com", smtp_port = 465 },
    fastmail = { imap = "imap.fastmail.com", imap_port = 993,
                 pop3 = "pop.fastmail.com", pop3_port = 995,
                 smtp = "smtp.fastmail.com", smtp_port = 465 },
}

-- 生成 daemon 读取的多账号 config。所有连接字段只来自账号条目或预设；
-- 不再读取已移除的全局单账号 Setting，也不跨账号借用 account.local.json 的凭据。
local function buildOneConfig(acct, idx)
    local protocol = acct.protocol or "imap"
    local preset = acct.preset or "126"
    if preset == "auto" or preset == "" then preset = inferPreset(acct.email) end
    if protocol == "exchange" then preset = "outlook" end
    local p = PRESETS[preset]

    local imap_host = acct.imap_host
    local smtp_host = acct.smtp_host
    local pop3_host = acct.pop3_host
    local imap_port = tonumber(acct.imap_port)
    local smtp_port = tonumber(acct.smtp_port)
    local pop3_port = tonumber(acct.pop3_port)
    if p then
        if not imap_host or imap_host == "" then
            imap_host = p.imap
            if not imap_port or imap_port == 993 then imap_port = p.imap_port end
        end
        if not smtp_host or smtp_host == "" then
            smtp_host = p.smtp
            if not smtp_port or smtp_port == 465 then smtp_port = p.smtp_port end
        end
        if (not pop3_host or pop3_host == "") and p.pop3 and p.pop3 ~= "" then
            pop3_host = p.pop3
            if not pop3_port or pop3_port == 995 then pop3_port = p.pop3_port end
        end
    end
    if not imap_host or imap_host == "" then imap_host = "" end
    if not smtp_host or smtp_host == "" then smtp_host = "" end
    if not pop3_host or pop3_host == "" then pop3_host = "" end
    if not imap_port then imap_port = 993 end
    if not smtp_port then smtp_port = 465 end
    if not pop3_port then pop3_port = 995 end

    local token_cache = dataDir and (dataDir .. "/oauth-token-" .. idx .. ".json")
        or ("oauth-token-" .. idx .. ".json")

    return {
        id          = acct.id or ("account" .. idx),
        alias       = (acct.alias and acct.alias ~= "" and acct.alias) or acct.email or ("账户" .. idx),
        email       = acct.email or "",
        password    = acct.password or "",
        smtp_user   = acct.smtp_user or acct.email or "",
        imap_host   = imap_host,
        imap_port   = imap_port,
        pop3_host   = pop3_host,
        pop3_port   = pop3_port,
        smtp_host   = smtp_host,
        smtp_port   = smtp_port,
        protocol    = (protocol == "exchange") and "imap" or protocol,
        insecure_tls = (acct.insecure_tls == true or tonumber(acct.insecure_tls) == 1) and 1 or 0,
        pop3_interval = (tonumber(acct.pop3_interval) or getConfigInt("pop3_interval", 60)) * 60,
        days        = tonumber(acct.days) or 7,
        max_mails   = tonumber(acct.max_mails) or getConfigInt("max_mails", 40),
        auth_mode   = acct.auth_mode or "password",
        client_id   = acct.client_id or "",
        tenant_id   = acct.tenant_id or "common",
        oauth_scope = acct.oauth_scope or
            "offline_access https://outlook.office.com/IMAP.AccessAsUser.All https://outlook.office.com/SMTP.Send",
        token_cache = acct.token_cache or token_cache,
    }
end

local function buildDaemonConfigs()
    local accounts = readAccounts()
    local out = {}
    for i, acct in ipairs(accounts) do
        if type(acct) == "table" then
            out[#out + 1] = buildOneConfig(acct, i)
        end
    end
    return out
end

local function configSignature(cfgs)
    local parts = {}
    for _, cfg in ipairs(cfgs) do
        parts[#parts + 1] = table.concat({
            cfg.id, cfg.email, cfg.password, cfg.imap_host, tostring(cfg.imap_port),
            cfg.smtp_host, tostring(cfg.smtp_port), cfg.protocol,
            tostring(cfg.days), tostring(cfg.max_mails),
            cfg.insecure_tls and "1" or "0",
        }, "|")
    end
    return table.concat(parts, "||")
end

local function writeDaemonConfig(cfgs)
    local encoded = noctalia.json.encode({ accounts = cfgs })
    if not encoded then return false end
    return noctalia.writeFile(configPath, encoded) == true
end

-- ---------------- 账号管理（面板 GUI 配置多邮箱）----------------
-- accounts.json 是账号唯一真源；设置窗口的全局值仅作兜底。
-- 面板只读脱敏视图：passwordSet 表示"已配置授权码"，绝不回传明文。

local function accountsFilePath()
    local pluginDir = noctalia.pluginDir and noctalia.pluginDir() or ""
    return (pluginDir ~= "" and (pluginDir .. "/accounts.json") or "accounts.json")
end

local function readAccountsRaw()
    local list = readAccounts()
    local out = {}
    for _, a in ipairs(list) do
        if type(a) == "table" then out[#out + 1] = a end
    end
    return out
end

local function writeAccountsRaw(list)
    local encoded = noctalia.json.encode({ accounts = list })
    if not encoded then return false end
    return noctalia.writeFile(accountsFilePath(), encoded) == true
end

-- 发布脱敏账号列表给面板；password 用掩码替代，仅暴露是否设置过。
local function publishAccounts()
    local out = {}
    for _, a in ipairs(readAccountsRaw()) do
        out[#out + 1] = {
            id           = tostring(a.id or ""),
            alias        = tostring(a.alias or a.email or ""),
            email        = tostring(a.email or ""),
            protocol     = tostring(a.protocol or "imap"),
            preset       = tostring(a.preset or "custom"),
            imap_host    = tostring(a.imap_host or ""),
            imap_port    = tonumber(a.imap_port) or 993,
            smtp_host    = tostring(a.smtp_host or ""),
            smtp_port    = tonumber(a.smtp_port) or 465,
            smtp_user    = tostring(a.smtp_user or ""),
            days         = tonumber(a.days) or 7,
            insecure_tls = (a.insecure_tls == true or tonumber(a.insecure_tls) == 1) and 1 or 0,
            passwordSet  = (a.password ~= nil and a.password ~= ""),
        }
    end
    view.accountsConfig = out
    view.accountsReady = true
    publish()
end

local function findAccountIndex(id)
    for i, a in ipairs(readAccountsRaw()) do
        if tostring(a.id or "") == id then return i end
    end
    return 0
end

local function recomputeUnread()
    local total = 0
    for _, n in pairs(view.accountUnread or {}) do total = total + (tonumber(n) or 0) end
    view.unread = total
end

local function recomputeArchiveCounts()
    local sent, deleted = 0, 0
    for _, n in pairs(view.sentCountByAccount or {}) do sent = sent + (tonumber(n) or 0) end
    for _, n in pairs(view.deletedCountByAccount or {}) do deleted = deleted + (tonumber(n) or 0) end
    view.sentCount = sent
    view.deletedCount = deleted
end

-- 账号真源（accounts.json + 设置槽位）变化后同步运行时缓存：
-- 清掉已不存在账号的别名、基线、未读/归档计数、已读标记与列表条目，
-- 并把仍指向被删账号的筛选、选中态、正文/编辑态回退到安全值。
-- 依据：删除账号仅改 accounts.json 时，panel 的账号筛选胶囊来自
-- view.accountAliases / view.baselineByAccount，旧条目会一直残留。
local function pruneAccountState()
    local valid = {}
    local list = readAccountsRaw()
    for _, a in ipairs(list) do
        local id = tostring(a.id or "")
        if id ~= "" then valid[id] = true end
    end

    local function pruneMap(map)
        if type(map) ~= "table" then return end
        local remove = {}
        for id in pairs(map) do
            if not valid[tostring(id)] then remove[#remove + 1] = id end
        end
        for _, id in ipairs(remove) do map[id] = nil end
    end
    pruneMap(view.accountAliases)
    pruneMap(view.baselineByAccount)
    pruneMap(view.accountUnread)
    pruneMap(view.sentCountByAccount)
    pruneMap(view.deletedCountByAccount)

    if type(view.readKeys) == "table" then
        -- key 形如 "<account>:<uid>"，uid 为数字；账号 id 本身可能含冒号。
        local remove = {}
        for k in pairs(view.readKeys) do
            local aid = tostring(k):match("^(.*):%d+$")
            if aid ~= nil and not valid[aid] then remove[#remove + 1] = k end
        end
        for _, k in ipairs(remove) do view.readKeys[k] = nil end
    end

    local function pruneList(list)
        if type(list) ~= "table" then return list end
        local kept = {}
        for _, m in ipairs(list) do
            local aid = tostring(m.account or "")
            if aid == "" or valid[aid] then kept[#kept + 1] = m end
        end
        return kept
    end
    view.mails = pruneList(view.mails)
    view.sentMails = pruneList(view.sentMails)
    view.deletedMails = pruneList(view.deletedMails)

    local af = tostring(view.accountFilter or "all")
    if af ~= "all" and not valid[af] then view.accountFilter = "all" end

    local selAcct = tostring(view.selectedAccount or "")
    local bodyAcct = tostring(view.bodyAccount or "")
    if (selAcct ~= "" and not valid[selAcct]) or (bodyAcct ~= "" and not valid[bodyAcct]) then
        view.selectedUid = 0
        view.selectedAccount = nil
        view.body = ""
        view.bodyAccount = nil
        view.images = {}
        if view.view == "detail" or view.view == "reply" then view.view = "list" end
    end

    local editId = tostring(view.accountEditId or "")
    if editId ~= "" and not valid[editId] then
        view.accountEditId = ""
        if view.view == "accountEdit" then view.view = "accounts" end
    end

    recomputeUnread()
    recomputeArchiveCounts()
end

-- 新账号内部 ID：取邮箱本地部分的小写 ASCII 标识，冲突自动追加序号。
local function newAccountId(list, email)
    local localPart = tostring(email or ""):match("^([^@]+)@") or ""
    local base = localPart:lower():gsub("[^%w_%.%-]", "")
    base = base:gsub("^[%._%-]+", ""):gsub("[%._%-]+$", "")
    if base == "" or #base > 32 then base = "account" end
    local used = {}
    for _, a in ipairs(list) do used[tostring(a.id or "")] = true end
    if not used[base] then return base end
    local n = 2
    while used[base .. n] do n = n + 1 end
    return base .. n
end

-- 保存账号：新增时 payload.id 可留空自动生成；编辑时 originalId 指向原账号并保留其 ID。
-- password 为空=保留原授权码。
local function saveAccount(payload)
    local id = tostring(payload.id or ""):gsub("%s+", "")
    local originalId = tostring(payload.originalId or ""):gsub("%s+", "")
    local alias = tostring(payload.alias or "")
    local email = tostring(payload.email or "")
    if email == "" then
        notice("保存失败：邮箱地址不能为空")
        return false
    end
    if not email:match("@") then
        notice("保存失败：邮箱地址格式不正确")
        return false
    end
    local list = readAccountsRaw()
    local idx = 0
    if originalId ~= "" then
        idx = findAccountIndex(originalId)
        if idx == 0 then
            notice("保存失败：原账号不存在")
            return false
        end
        if id == "" then id = originalId end
        if id ~= originalId then
            for i, a in ipairs(list) do
                if i ~= idx and tostring(a.id or "") == id then
                    notice("保存失败：账号 ID 已存在")
                    return false
                end
            end
        end
    else
        if id == "" then id = newAccountId(list, email) end
        if findAccountIndex(id) > 0 then
            notice("保存失败：账号 ID 已存在")
            return false
        end
        idx = 0
    end
    local acct = (idx > 0) and list[idx] or {}
    acct.id = id
    acct.alias = (alias ~= "" and alias or email)
    acct.email = email
    acct.protocol = tostring(payload.protocol or acct.protocol or "imap")
    acct.preset = tostring(payload.preset or acct.preset or "custom")
    -- 授权码：只有用户输入了新值才覆盖，避免脱敏掩码写回。
    if payload.password and payload.password ~= "" then acct.password = payload.password end
    local function num(v, def) local n = tonumber(v); return n and n or def end
    acct.imap_port = num(payload.imap_port, acct.imap_port or 993)
    acct.smtp_port = num(payload.smtp_port, acct.smtp_port or 465)
    acct.pop3_port = num(payload.pop3_port, acct.pop3_port or 995)
    acct.days = num(payload.days, acct.days or 7)
    -- 仅当本次提交显式携带该字段才更新，避免编辑表单未包含时把 1 清成 0。
    if payload.insecure_tls ~= nil then
        acct.insecure_tls = (payload.insecure_tls == true or payload.insecure_tls == "true"
            or tonumber(payload.insecure_tls) == 1) and 1 or 0
    end
    -- 字符串字段：显式传入空串时保留原值（避免误清空已配好的服务器）。
    local function keep(field) local v = tostring(payload[field] or ""); if v ~= "" then acct[field] = v end end
    keep("smtp_user"); keep("imap_host"); keep("smtp_host"); keep("pop3_host")
    if idx > 0 then list[idx] = acct else list[#list + 1] = acct end
    if writeAccountsRaw(list) then
        log("账号已保存：" .. id .. "（" .. acct.email .. "）")
        pruneAccountState()
        view.accountAliases = view.accountAliases or {}
        view.accountAliases[id] = acct.alias
        notice("已保存账号：" .. acct.alias)
        publishAccounts()
        onConfigChanged()   -- 配置签名变化会自动重启 daemon
        return true
    else
        notice("保存失败：无法写入 accounts.json")
        return false
    end
end

local function isKnownAccount(aid)
    if not view.accountsReady then return true end
    if aid == nil or aid == "" then return true end
    for _, a in ipairs(view.accountsConfig or {}) do
        if tostring(a.id or "") == tostring(aid) then return true end
    end
    return false
end

local function deleteAccount(id)
    id = tostring(id or "")
    local list = readAccountsRaw()
    local idx = findAccountIndex(id)
    if idx == 0 then notice("删除失败：账号不存在"); return false end
    local removed = table.remove(list, idx)
    if writeAccountsRaw(list) then
        log("账号已删除：" .. id)
        pruneAccountState()
        notice("已删除账号：" .. tostring(removed.alias or id))
        publishAccounts()
        onConfigChanged()
        return true
    else
        notice("删除失败：无法写入 accounts.json")
        return false
    end
end

-- ---------------- 守护进程生命周期 ----------------

local function ensureDirs()
    dataDir = noctalia.pluginDataDir()
    if not dataDir or dataDir == "" then dataDir = "." end
    configPath = dataDir .. "/daemon-config.json"
    socketPath = dataDir .. "/maild.sock"
    local pluginDir = noctalia.pluginDir and noctalia.pluginDir() or ""
    daemonPath = pluginDir .. "/daemon/maild"
    noctalia.mkdirAll(dataDir)
    noctalia.mkdirAll(dataDir .. "/images")
end

-- ---------------- 正文图片下载 ----------------
local imageSeq = 0
local function simpleHash(s)
    local h = 5381
    for i = 1, #s do h = (h * 33 + string.byte(s, i)) % 1000000007 end
    return tostring(h)
end

-- 下载邮件图片到本地供面板 ui.image 显示。URL 可能很多，限制数量并串行发布。
local function loadMailImages(account, imagesJson)
    view.images = {}
    local urls = noctalia.json.decode(imagesJson or "[]")
    if type(urls) ~= "table" then publish(); return end
    local n = 0
    for _, url in ipairs(urls) do
        if type(url) == "string" and n < 8 then
            n = n + 1
            local fname = simpleHash(url) .. ".img"
            local dest = dataDir .. "/images/" .. fname
            imageSeq = imageSeq + 1
            local seq = imageSeq
            if noctalia.fileExists and noctalia.fileExists(dest) then
                view.images[#view.images + 1] = { path = dest, url = url, seq = seq }
            else
                noctalia.download(url, dest, function(ok)
                    if ok and seq >= imageSeq - 8 then
                        view.images[#view.images + 1] = { path = dest, url = url, seq = seq }
                        table.sort(view.images, function(a, b) return a.seq < b.seq end)
                        publish()
                    end
                end)
            end
        end
    end
    publish()
end

local function checkDaemonBin()
    if noctalia.commandExists and noctalia.commandExists(daemonPath) then
        return true
    end
    -- commandExists 查 PATH，查不到时回退到文件存在性判断
    return noctalia.fileExists and noctalia.fileExists(daemonPath) or false
end

local function startDaemon()
    if daemonStarted then return end
    if not checkDaemonBin() then
        view.status = "error"
        view.statusText = "缺少 maild 二进制，请先编译"
        publish()
        noctalia.notifyError("EmailBird 无法启动", view.statusText)
        return
    end

    local cfgs = buildDaemonConfigs()
    if #cfgs == 0 then
        -- 允许删除全部账号：0 账号时停掉 daemon 与连接，界面提示从账号管理添加。
        lastConfigSignature = ""
        view.configured = false
        view.status = "off"
        view.statusText = "暂无邮箱账号，点击右上角账号管理添加"
        publish()
        return
    end
    local valid = 0
    for _, cfg in ipairs(cfgs) do
        if cfg.email ~= "" and cfg.password ~= "" then valid = valid + 1 end
    end
    if valid == 0 then
        view.status = "error"
        view.statusText = "请配置邮箱地址和密码/授权码"
        publish()
        return
    end
    writeDaemonConfig(cfgs)
    lastConfigSignature = configSignature(cfgs)
    view.configured = true

    -- 清理陈旧 socket
    if socketPath and noctalia.fileExists(socketPath) then
        noctalia.removeFile(socketPath)
    end

    local command = daemonPath
        .. " --config " .. shellQuote(configPath)
        .. " --socket " .. shellQuote(socketPath)

    daemonGeneration = daemonGeneration + 1
    local generation = daemonGeneration
    daemonStarted = noctalia.runStream(command, function(line)
        onDaemonLine(line, generation)
    end)

    if not daemonStarted then
        view.status = "error"
        view.statusText = "无法启动邮件守护进程"
        publish()
        noctalia.notifyError("EmailBird 无法启动", view.statusText)
    else
        view.status = "starting"
        view.statusText = "正在连接邮件服务器…"
        publish()
    end
end

-- 精确终止当前 maild：daemon 启动时把 PID 写到 <socket>.pid，退出时自行清理。
-- 校验 /proc/<pid>/cmdline 含 maild，避免 PID 复用误杀无关进程。
-- 依据：2026-12-20 实测 stopDaemon 只删 socket 不杀进程，restart 后残留旧
-- maild 继续 LISTEN 同一路径，造成"进程在/socket 被删"僵死态与双实例竞态。
local function terminateDaemonProcess(callback)
    local pid_path = socketPath and (socketPath .. ".pid") or nil
    local pid = pid_path and tonumber((noctalia.readFile(pid_path) or ""):match("^%s*(%d+)%s*$")) or nil
    local function cleanup()
        if pid_path and noctalia.fileExists(pid_path) then noctalia.removeFile(pid_path) end
        if socketPath and noctalia.fileExists(socketPath) then noctalia.removeFile(socketPath) end
        if callback then callback() end
    end
    if pid and pid > 1 then
        local cmdline = noctalia.readFile("/proc/" .. pid .. "/cmdline") or ""
        if cmdline:find("maild", 1, true) then
            noctalia.runAsync({ "kill", "-TERM", tostring(pid) }, function()
                -- 给 daemon 时间处理信号并自行 unlink socket。
                noctalia.runAsync({ "sh", "-c",
                    "i=0; while [ $i -lt 30 ] && [ -d /proc/" .. pid .. " ]; do sleep 0.1; i=$((i+1)); done; exit 0" },
                    cleanup)
                return
            end)
            return
        end
    end
    cleanup()
end

local function stopDaemon()
    if not daemonStarted then return end
    daemonStarted = false
    daemonReady = false
    terminateDaemonProcess()
end

-- 所有启动入口统一走这里：先精确终止可能残留的旧 maild，再启动新实例，
-- 避免热重载/配置变更后出现双进程争用同一 socket 的僵死态。
local function startDaemonAfterClean()
    if daemonStarted then return end
    terminateDaemonProcess(function() startDaemon() end)
end

-- ---------------- 事件解析 ----------------

local function handleNewMail(count, accountId, alias)
    -- 按账号累计未读：新邮件事件给出该账号的 EXISTS 总数。
    local per = view.accountUnread or {}
    local prev = tonumber(view.baselineByAccount and view.baselineByAccount[accountId]) or 0
    local added = math.max((tonumber(count) or 0) - prev, 1)
    per[accountId] = (tonumber(per[accountId]) or 0) + added
    view.accountUnread = per
    view.baselineByAccount = view.baselineByAccount or {}
    view.baselineByAccount[accountId] = tonumber(count) or 0
    recomputeUnread()

    local info = pendingMailInfo
    pendingMailInfo = {}
    local from = common.senderName(info.from)
    local subject = info.subject or ""
    local who = alias or accountId or ""
    local title = "新邮件 · " .. (from ~= "" and from or who)
    local showBody = getConfigBool("notify_body", true)
    local msg = (showBody and subject ~= "") and subject or "收到 1 封新邮件"
    log("新邮件通知 account=" .. tostring(accountId) .. " from=" .. from .. " subject=" .. subject)
    noctalia.notify(title, msg)
    notice("新邮件：" .. who .. " · " .. from .. " — " .. common.truncate(subject, 24))
end

function onDaemonLine(line, generation)
    if generation ~= daemonGeneration then return end
    local event, decodeErr = noctalia.json.decode(line)
    if type(event) ~= "table" then
        log("事件解析失败：" .. tostring(decodeErr) .. " 原文=" .. tostring(line))
        return
    end

    local t = event.type
    -- 已删除账号的迟到事件（旧 daemon 尾包/竞态）不得把缓存/角标写回来。
    local acctEvents = { baseline = true, new_mail = true, unread_count = true,
        mail_list = true, sent_list = true, deleted_list = true, mail_body = true,
        mail_images = true, sent_count = true, deleted_count = true,
        deleted = true, marked_read = true }
    if acctEvents[t] and event.account ~= nil and not isKnownAccount(event.account) then
        if t == "mail_list" then view.busy = false; publish() end
        return
    end
    if t == "status" then
        local state = event.state or ""
        view.status = state
        if state == "starting" then
            view.statusText = "正在连接…"
        elseif state == "idle" or state == "idle_renewed" then
            view.statusText = "IMAP IDLE 已连接（事件推送）"
            daemonReady = true
        elseif state == "connected" then
            view.statusText = "已连接"
            daemonReady = true
        elseif state == "pop3_mode" then
            view.statusText = "POP3 定时检查模式"
        elseif state == "disconnected" then
            -- Transient drop: daemon auto-reconnects in ~5s. Keep daemonReady
            -- true so the UI shows "reconnecting" instead of a fatal error.
            view.statusText = "连接中断，正在重连…"
        elseif state == "synced" then
            view.statusText = "已同步"
        end
        publish()
    elseif t == "baseline" then
        local aid = event.account or "account0"
        view.baselineByAccount = view.baselineByAccount or {}
        view.baselineByAccount[aid] = tonumber(event.count) or 0
        -- 记录账号别名，供面板账号切换胶囊显示。
        if event.alias then
            view.accountAliases = view.accountAliases or {}
            view.accountAliases[aid] = event.alias
        end
        publish()
    elseif t == "new_mail" then
        handleNewMail(tonumber(event.count) or 0, event.account or "account0", event.alias)
    elseif t == "unread_count" then
        -- 服务器真实未读数（SEARCH UNSEEN），覆盖本地增量估算。
        -- 无 IDLE 的服务器（126/Coremail）及重载前已到达的邮件，只有这条
        -- 路径能反映到角标；new_mail 的 EXISTS 增量检测不到它们。
        local aid = event.account or "account0"
        view.accountUnread = view.accountUnread or {}
        view.accountUnread[aid] = tonumber(event.count) or 0
        recomputeUnread()
        publish()
    elseif t == "mail_info" then
        pendingMailInfo.from = event.from or pendingMailInfo.from
        pendingMailInfo.subject = event.subject or pendingMailInfo.subject
    elseif t == "mail_list" then
        -- daemon 以 items 字段给出 JSON 数组字符串；每条带 account/alias。
        if event.items then
            local items = noctalia.json.decode(event.items)
            if type(items) == "table" then
                -- 未读态以服务器 FLAGS 为准：daemon 的 mail_list 已带权威 unread
                -- 字段（SEARCH UNSEEN 同源）。仅当服务器字段缺失时退回本地 readKeys。
                view.readKeys = view.readKeys or {}
                for _, m in ipairs(items) do
                    local k = tostring(m.account or event.account or "") .. ":" .. tostring(m.uid)
                    if type(m.unread) ~= "boolean" then
                        m.unread = not view.readKeys[k]
                    else
                        -- 本地已打开过的邮件即使服务器尚未同步 \Seen 也视为已读。
                        if view.readKeys[k] then m.unread = false end
                    end
                end
                if event.account then
                    -- 单账号列表：替换该账号的旧条目，保留其他账号。
                    local merged = {}
                    for _, m in ipairs(view.mails or {}) do
                        if m.account ~= event.account then merged[#merged + 1] = m end
                    end
                    for _, m in ipairs(items) do merged[#merged + 1] = m end
                    view.mails = merged
                else
                    view.mails = items
                end
            end
        end
        view.busy = false
        publish()
    elseif t == "sent_list" or t == "deleted_list" then
        -- 服务器真实归档文件夹列表（\Sent / \Trash），按账号替换，
        -- 点击统计色块筛选时由 panel 显示。条目带 archive=true。
        local field = (t == "sent_list") and "sentMails" or "deletedMails"
        if event.items then
            local items = noctalia.json.decode(event.items)
            if type(items) == "table" then
                if event.account then
                    local merged = {}
                    for _, m in ipairs(view[field] or {}) do
                        if m.account ~= event.account then merged[#merged + 1] = m end
                    end
                    for _, m in ipairs(items) do
                        m.archive = true
                        m.unread = false
                        merged[#merged + 1] = m
                    end
                    view[field] = merged
                else
                    for _, m in ipairs(items) do m.archive = true; m.unread = false end
                    view[field] = items
                end
            end
        end
        publish()
    elseif t == "mail_body" then
        view.body = event.text or ""
        view.bodyAccount = event.account
        view.images = {}          -- 切正文时清掉上一封的图片
        view.view = "detail"
        view.busy = false
        publish()
    elseif t == "mail_images" then
        -- 图片事件紧随 mail_body；仅处理当前正文账号，避免多账号串扰
        if event.account == view.bodyAccount then
            loadMailImages(event.account, event.images)
        end
    elseif t == "sent_count" then
        -- 服务器 \Sent 真实数量（按账号累加，避免多账号互相覆盖）
        local aid = event.account or "account0"
        view.sentCountByAccount = view.sentCountByAccount or {}
        view.sentCountByAccount[aid] = tonumber(event.count) or 0
        local sum = 0
        for _, n in pairs(view.sentCountByAccount) do sum = sum + (tonumber(n) or 0) end
        view.sentCount = sum
        publish()
    elseif t == "deleted_count" then
        -- 服务器 \Trash 真实数量（按账号累加）
        local aid = event.account or "account0"
        view.deletedCountByAccount = view.deletedCountByAccount or {}
        view.deletedCountByAccount[aid] = tonumber(event.count) or 0
        local sum = 0
        for _, n in pairs(view.deletedCountByAccount) do sum = sum + (tonumber(n) or 0) end
        view.deletedCount = sum
        publish()
    elseif t == "deleted" then
        local uid = tonumber(event.count) or 0
        local aid = event.account
        for i, m in ipairs(view.mails) do
            if tonumber(m.uid) == uid and (not aid or m.account == aid) then
                -- 保存被删邮件对象供"已删除"列表显示（daemon 的 deleted 事件
                -- 只带 uid，正文已被移除，这里在移除前留一份摘要）。
                view.deletedMails = view.deletedMails or {}
                m.archive = true
                view.deletedMails[#view.deletedMails + 1] = m
                table.remove(view.mails, i) break
            end
        end
        if view.selectedUid == uid then
            view.selectedUid = 0
            view.body = ""
            view.view = "list"
        end
        view.deletedCount = (tonumber(view.deletedCount) or 0) + 1
        notice("邮件已删除")
        publish()
    elseif t == "marked_read" then
        notice("已标记为已读")
        publish()
    elseif t == "error" then
        -- Show the message but do not pin view.status to "error": status events
        -- (idle/disconnected) own the connection state so a successful reconnect
        -- or later sync can cleanly restore the UI. Transient errors no longer
        -- get a notification; only the message text updates.
        view.statusText = event.message or "发生错误"
        publish()
    end
end

-- ---------------- 命令通道（panel → daemon） ----------------

-- 守护进程通道自愈：socket 丢失（进程僵死、热重载残留、崩溃）或命令失败时，
-- 清理残留 maild 进程并重启守护进程，等待 socket 重新就绪后重试命令。
-- 依据：2026-12-20 实测 maild 进程仍在但 socket 文件被删 → sendCommand 直接报
-- "守护进程未就绪" → 弹窗显示"同步失败"，且无自愈手段。
local daemonRecovering = false
local recoveryWaiters = {}
local cmdSeq = 0

local function recoverDaemon(callback)
    if callback then recoveryWaiters[#recoveryWaiters + 1] = callback end
    if daemonRecovering then return end  -- 并发命令共享一次恢复
    daemonRecovering = true
    log("守护进程通道异常，正在自愈重启")
    view.status = "starting"
    view.statusText = "正在重新连接邮件服务器…"
    publish()
    -- [d]aemon 防止 pkill 匹配到命令行自身。
    daemonStarted = false
    daemonReady = false
    -- 先精确终止旧实例（若有），再启动新实例，避免双进程争用同一 socket。
    terminateDaemonProcess(function()
        startDaemon()
        -- 等新 daemon bind 出 socket（daemon 启动时立即 bind，再连服务器）。
        local waitCmd = "i=0; while [ $i -lt 60 ]; do [ -S '" .. tostring(socketPath)
            .. "' ] && exit 0; sleep 0.1; i=$((i+1)); done; exit 1"
        noctalia.runAsync({ "sh", "-c", waitCmd }, function(result)
            daemonRecovering = false
            local recovered = (result.exitCode == 0)
            local waiters = recoveryWaiters
            recoveryWaiters = {}
            for _, w in ipairs(waiters) do w(recovered) end
        end)
    end)
end

local function sendCommand(request, callback, retried)
    local function finish(ok, err)
        if not retried then
            -- 通道缺失/命令失败：重启守护进程后至多重试一次，避免死循环。
            recoverDaemon(function(recovered)
                if recovered then
                    sendCommand(request, callback, true)
                elseif callback then
                    callback(false, err .. "（守护进程重启失败）")
                end
            end)
        elseif callback then
            callback(ok, err)
        end
    end

    if not socketPath or not noctalia.fileExists(socketPath) then
        finish(false, "守护进程未就绪")
        return false
    end
    local encoded = noctalia.json.encode(request)
    if not encoded then
        if callback then callback(false, "命令编码失败") end
        return false
    end
    -- 每次命令用唯一文件名，避免多账号并发 sync/list 互相覆盖 cmd.json。
    cmdSeq = cmdSeq + 1
    local tmp = dataDir .. "/cmd-" .. tostring(cmdSeq) .. ".json"
    if not noctalia.writeFile(tmp, encoded) then
        if callback then callback(false, "命令写入失败") end
        return false
    end
    -- 用 maild 自身的 command 子命令连接 unix socket（无 luasocket 依赖）。
    local ok = noctalia.runAsync({
        daemonPath, "command",
        "--socket", socketPath,
        "--request-file", tmp,
    }, function(result)
        noctalia.removeFile(tmp)
        if result.exitCode ~= 0 then
            finish(false, result.stdout or result.stderr or "命令失败")
        elseif callback then
            callback(true, result.stdout or "")
        end
    end)
    if not ok then
        noctalia.removeFile(tmp)
        finish(false, "无法执行命令")
    end
    return ok
end

-- 处理面板动作
local function handleAction(payload)
    local action = payload.action
    local account = payload.account or nil
    if action == "sync" then
        view.busy = true
        publish()
        -- 无指定账号时同步全部账号。
        local cfgs = buildDaemonConfigs()
        if account then
            sendCommand({ action = "sync", account = account }, function(ok)
                view.busy = false; if not ok then notice("同步失败") end; publish()
            end)
        else
            local remaining = #cfgs
            for _, c in ipairs(cfgs) do
                sendCommand({ action = "sync", account = c.id }, function(ok)
                    remaining = remaining - 1
                    view.busy = remaining > 0
                    if not ok then notice("同步失败：" .. c.alias) end
                    publish()
                end)
            end
            if remaining == 0 then view.busy = false; publish() end
        end
    elseif action == "list" then
        local cfgs = buildDaemonConfigs()
        if account then
            view.busy = true
            publish()
            sendCommand({ action = "list", account = account })
        elseif #cfgs == 0 then
            -- 无账号：没有 daemon 可连，直接清空 busy，避免一直转圈。
            view.busy = false
            publish()
        else
            view.busy = true
            publish()
            -- 列出全部账号：每个账号的 mail_list 事件按 account 合并。
            for _, c in ipairs(cfgs) do
                sendCommand({ action = "list", account = c.id })
            end
        end
    elseif action == "read" then
        local uid = tonumber(payload.uid) or 0
        view.busy = true
        view.selectedUid = uid
        view.selectedAccount = account
        -- 归档条目（已发送/已删除）不在服务器，只做本地详情，不发 daemon 命令。
        if payload.archive then
            -- sent/deleted 条目在 panel 侧按当前筛选定位，service 这里只记录
            -- 选中态；正文由 panel 从条目 body 字段本地取，不覆盖。
            view.view = "detail"
            view.body = ""
            publish()
            return
        end
        -- 记录逐封已读（daemon 的 mail_list 不带 \Seen 标志，面板靠本地
        -- readKeys 判定未读）。用 account:uid 复合键避免多账号 uid 冲突。
        local key = tostring(account or "") .. ":" .. tostring(uid)
        view.readKeys = view.readKeys or {}
        local wasUnread = view.readKeys[key] ~= true
        view.readKeys[key] = true
        for _, m in ipairs(view.mails or {}) do
            if tonumber(m.uid) == uid and (not account or m.account == account) then
                if m.unread ~= false then wasUnread = true end
                m.unread = false
            end
        end
        -- 角标数字随之递减：打开一封此前未读的邮件，对应账号未读 -1。
        if wasUnread then
            local aid = account or "account0"
            view.accountUnread = view.accountUnread or {}
            local cur = tonumber(view.accountUnread[aid]) or 0
            if cur > 0 then
                view.accountUnread[aid] = cur - 1
                recomputeUnread()
            end
        end
        publish()
        sendCommand({ action = "read", uid = uid, account = account })
        sendCommand({ action = "mark_read", uid = uid, account = account })
    elseif action == "delete" then
        local uid = tonumber(payload.uid) or 0
        if uid > 0 then
            sendCommand({ action = "delete", uid = uid, account = account })
        end
    elseif action == "delete_batch" then
        -- 多选删除：archiveField 非空表示 sent/deleted 本地归档条目（不在服务器），
        -- 直接从对应列表移除；其余为服务器邮件，串行发 delete 避免并发命令交错。
        local sels = payload.selections or {}
        local archiveField = payload.archiveField or ""
        local removedArchive = 0
        local serverSels = {}
        if archiveField ~= "" and type(view[archiveField]) == "table" then
            local kill = {}
            for _, sel in ipairs(sels) do kill[tonumber(sel.uid) or 0] = true end
            local kept = {}
            for _, m in ipairs(view[archiveField]) do
                if kill[tonumber(m.uid)] then removedArchive = removedArchive + 1
                else kept[#kept + 1] = m end
            end
            view[archiveField] = kept
            local counter = archiveField == "sentMails" and "sentCount" or "deletedCount"
            view[counter] = math.max(0, (tonumber(view[counter]) or 0) - removedArchive)
        else
            for _, sel in ipairs(sels) do
                local uid = tonumber(sel.uid) or 0
                if uid > 0 then
                    serverSels[#serverSels + 1] = { uid = uid, account = sel.account or "" }
                end
            end
        end
        local total = removedArchive + #serverSels
        local function sendNext(i, okCount)
            if i > #serverSels then
                if total > 0 then notice("已删除 " .. total .. " 封邮件") end
                publish()
                return
            end
            local sel = serverSels[i]
            sendCommand({ action = "delete", uid = sel.uid, account = sel.account }, function(ok)
                sendNext(i + 1, okCount + (ok and 1 or 0))
            end)
        end
        if #serverSels > 0 then
            view.busy = true
            publish()
            sendNext(1, 0)
        else
            if total > 0 then notice("已删除 " .. total .. " 封邮件") end
            publish()
        end
    elseif action == "reply" then
        local to = payload.to or ""
        local subject = payload.subject or ""
        local body = payload.body or ""
        sendCommand({ action = "reply", to = to, subject = subject, body = body, account = account },
            function(ok, resp)
                if ok and string.find(resp, '"ok"%s*:%s*true') then
                    view.sentCount = (tonumber(view.sentCount) or 0) + 1
                    -- 保存已发送条目供"已发送"列表显示。date 用中文，
                    -- panel 的 formatDate 解析失败会原样显示。
                    view.sentMails = view.sentMails or {}
                    view.sentMails[#view.sentMails + 1] = {
                        uid = view.sentCount,  -- 唯一 id，避免多条 sent 详情互相冲突
                        subject = subject,
                        from = to,
                        date = os.date("%Y年%m月%d日 %H:%M"),
                        account = account or "",
                        alias = nil,
                        email = nil,
                        unread = false,
                        archive = true,
                        body = body,
                    }
                    notice("回复已发送")
                    view.view = "list"
                else
                    notice("回复发送失败")
                end
                publish()
            end)
    elseif action == "back" then
        view.view = "list"
        view.body = ""
        publish()
    elseif action == "set_view" then
        view.view = payload.view or "list"
        if view.view == "accounts" then publishAccounts() end
        publish()
    elseif action == "account_new" then
        -- 新增账号：打开空白编辑表单。
        view.accountEditId = ""
        view.view = "accountEdit"
        publish()
    elseif action == "account_edit" then
        -- 编辑现有账号：只传 id，表单值从脱敏列表读取，不回传明文授权码。
        view.accountEditId = tostring(payload.id or "")
        view.view = "accountEdit"
        publish()
    elseif action == "account_save" then
        if saveAccount(payload) then
            view.view = "accounts"
            view.accountEditId = ""
            publishAccounts()
        end
    elseif action == "account_delete" then
        deleteAccount(payload.id)
        view.view = "accounts"
        publish()
    elseif action == "account_cancel" then
        view.view = "accounts"
        view.accountEditId = ""
        publishAccounts()
    elseif action == "set_filter" then
        -- 统计条点击切换列表筛选：all / unread / sent / deleted
        local f = payload.filter or "all"
        if f ~= "all" and f ~= "unread" and f ~= "sent" and f ~= "deleted" then f = "all" end
        view.filter = f
        view.view = "list"
        publish()
    elseif action == "set_account" then
        -- 账号切换胶囊：只显示指定账号的邮件；"all" 显示所有账号。
        local aid = payload.account or "all"
        if aid ~= "all" then
            -- 白名单校验：仅允许已知账号，避免任意值导致空列表。
            local known = false
            for id, _ in pairs(view.accountAliases or {}) do
                if id == aid then known = true break end
            end
            if not known then
                for id, _ in pairs(view.baselineByAccount or {}) do
                    if id == aid then known = true break end
                end
            end
            if not known then
                for _, a in ipairs(view.accountsConfig or {}) do
                    if tostring(a.id or "") == aid then known = true break end
                end
            end
            if not known then aid = "all" end
        end
        view.accountFilter = aid
        view.view = "list"
        view.selectedUid = 0
        publish()
    elseif action == "clear_unread" then
        view.unread = 0
        view.accountUnread = {}
        publish()
    end
end

-- ---------------- 生命周期 ----------------

function onConfigChanged()
    if not dataDir then return end
    local cfg = buildDaemonConfigs()
    local sig = configSignature(cfg)
    if sig ~= lastConfigSignature then
        -- 配置变更：配置真源同步到运行时状态，再重启守护进程应用新配置。
        pruneAccountState()
        publishAccounts()
        stopDaemon()
        daemonStarted = false
        view.mails = {}
        view.body = ""
        if view.view == "detail" or view.view == "reply" then view.view = "list" end
        view.selectedUid = 0
        publish()
        startDaemonAfterClean()
    end
end

function onEnable()
    ensureDirs()
    startDaemonAfterClean()
end

function onIpc(event, payload)
    if event == "action" and type(payload) == "table" then
        handleAction(payload)
    elseif event == "restart" then
        stopDaemon()
        daemonStarted = false
        startDaemonAfterClean()
    elseif (event == "sync" or event == "list" or event == "ping") then
        -- CLI 诊断入口：noctalia msg plugin local/emailbird:service all sync
        -- 实测（airRadio 源码注释）CLI 下 event 承载命令名、payload 为空串。
        handleAction({ action = event })
    end
end

function onExit()
    stopDaemon()
end

-- 顶层初始化（脚本加载/热重载时执行一次）
-- 关键：Noctalia 的 onEnable() 只在「显式启用」时触发，普通启动与热重载
-- （journalctl 可见 "hot reload: reloaded service"）都不会调用它。若把启动
-- 守护进程只放在 onEnable 里，热重载后 maild 不会运行、面板停在「未连接」。
-- 参考本机 bongoCat/airRadio/localAddress：初始化在顶层立即执行，onEnable 幂等补调。
ensureDirs()
noctalia.state.watch(ACTION_KEY, function(payload)
    if type(payload) == "table" and payload.action then
        handleAction(payload)
    end
end)
startDaemonAfterClean()   -- 先清残留进程再启动；内部 daemonStarted 守卫防重复
publishAccounts()         -- 账号列表真源同步到面板（accountsConfig / accountsReady）
