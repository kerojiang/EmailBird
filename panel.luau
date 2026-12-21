--!nonstrict
-- EmailBird 面板：Apple（iOS/macOS）质感
--   · 分组列表 / 大圆角材质卡片 / 胶囊按钮 / 三级文字层级
--   · 动效：视图入场缩放淡入（easeOutCubic）、状态点呼吸、hover 反馈
--   · 所有业务动作/状态键与旧版一致，仅重做视觉与动效层。
--
-- 依据（本机可验证）：
--   · 8 位 hex #RRGGBBAA 已被多个插件使用（#E8563F30 / #FFFFFF5E）。
--   · ui.column/row 支持 scale（bongoCat/widget.luau:174）、translateX/Y、opacity。
--   · ui.separator 支持 spacing/color（chinese-calendar、processes/panel.luau）。
--   · noctalia.nowMs() / isDarkMode() 为官方 Runtime API。

local common = require("./lib/common.luau")

local STATE_KEY  = common.STATE_KEY
local ACTION_KEY = common.ACTION_KEY

local view = noctalia.state.get(STATE_KEY) or common.defaultView()
local isOpen = false
local P = common.palette()
local CLEAR = "#00000000"  -- 全透明（ui 组件不接受 nil fill）

local replyTo = ""
local replySubject = ""
local replyBody = ""
local replyAccount = ""
-- ui.input 是 uncontrolled：value 只在创建时生效。每次进入回复视图换一个新 key，
-- 确保是全新空框，避免切换邮件时残留上一封的正文。
local replyKeySeq = 0
-- 新建邮件：独立于回复表单的本地态；每次点「新建邮件」重置并递增 key，
-- 收件人/主题/正文三个输入框都拿到新 key，保证是全新空框。
local composeTo = ""
local composeSubject = ""
local composeBody = ""
local composeAccount = ""
local composeKeySeq = 0
-- 发送附件：panel 本地待发送列表 { {path,name,size}, ... }（compose/reply 各自独立）。
local composeAttachments = {}
local replyAttachments = {}
-- 面板内文件选择器：宿主无文件选择对话框，按 listDir/fileInfo 在面板内浏览目录。
local pickerDir = ""
local pickerTarget = "compose"   -- 选完返回的视图：compose / reply
local pickerSelected = {}        -- path -> {path,name,size}
local pickerEntries = {}         -- 当前目录条目缓存 {name,path,isDir,size}
local pickerLoadedDir = ""       -- 缓存对应的目录
local pickerNotice = ""
local pickerHover = {}
local hoverUid = 0
local pulse = 0
local tickAcc = 0
-- 详情页删除的本地 loading 态：service 的 deleted 事件会把视图切回列表，
-- 这里用它收起旋转图层；失败时用 10s 看门狗兜底，避免永久转圈。
local deletePending = false
local deletePendingUid = 0
local deletePendingAccount = ""
local deleteStartAt = 0
local deleteSpin = 0

local function spinnerPath()
    return noctalia.pluginDir() .. "/assets/spinner-"
        .. (noctalia.isDarkMode() and "dark" or "light") .. ".svg"
end
local lastViewKey = ""
local viewStart = 0
-- 每次新打开一封邮件详情时递增：作为详情正文 ui.scroll 的 key，
-- 让宿主为每封邮件创建新的滚动视口（偏移从 0 开始），而不是复用上一封
-- 的滚动位置；正文异步加载/重渲染期间 key 不变，滚动位置得以保持。
local detailScrollSeq = 0
local render
local filteredMails   -- 前向声明：header() 在选择模式下需要取当前可见列表

-- 多选删除：panel 本地选中态（key = "account:uid"），不写 service 状态。
local selectMode = false
local selectedKeys = {}
local selectFilterKey = ""

-- 账号管理表单：panel 本地态；授权码留空表示"保留原值"，绝不预填明文。
local acctForm = {}
local acctHover = {}
local function resetAcctForm()
    acctForm = {
        id = "", alias = "", email = "", password = "",
        protocol = "imap", preset = "custom",
        imap_host = "", imap_port = "993", smtp_host = "", smtp_port = "465",
        pop3_host = "", pop3_port = "995", days = "7", insecure_tls = false,
    }
end
resetAcctForm()

local function sendAction(action, extra)
    local payload = extra or {}
    payload.action = action
    noctalia.state.set(ACTION_KEY, payload)
end

local function statusConnected()
    local s = view.status or "off"
    return s == "idle" or s == "idle_renewed" or s == "connected"
        or s == "synced" or s == "pop3_mode"
end

local function now()
    if noctalia.nowMs then return noctalia.nowMs() end
    return os.time() * 1000
end

-- ---------------- 附件（待发送列表 + 面板内文件选择） ----------------
local MAX_ATTACH_COUNT = 10
local MAX_ATTACH_SIZE = 10 * 1024 * 1024
local MAX_ATTACH_TOTAL = 20 * 1024 * 1024

local function attachBaseName(path)
    local base = string.match(tostring(path or ""), "([^/]+)$")
    if base and base ~= "" then return base end
    return tostring(path or "")
end

local function pendingList(target)
    if target == "reply" then return replyAttachments end
    return composeAttachments
end

local function pendingTotal(list)
    local total = 0
    for _, a in ipairs(list or {}) do total = total + (tonumber(a.size) or 0) end
    return total
end

-- 校验并加入待发送列表；返回 true 或 false, 原因。
local function addPendingAttachment(target, path, name, size)
    if path == nil or path == "" then return false, "无效的文件路径" end
    local list = pendingList(target)
    for _, a in ipairs(list) do
        if a.path == path then return true end   -- 重复选择同一个文件直接忽略
    end
    if #list >= MAX_ATTACH_COUNT then
        return false, "附件最多 " .. MAX_ATTACH_COUNT .. " 个"
    end
    local sz = tonumber(size) or 0
    if sz > MAX_ATTACH_SIZE then
        return false, "单个附件不能超过 10MB：" .. common.truncate(tostring(name or attachBaseName(path)), 18)
    end
    if pendingTotal(list) + sz > MAX_ATTACH_TOTAL then
        return false, "附件总大小不能超过 20MB"
    end
    list[#list + 1] = {
        path = path,
        name = (name and name ~= "") and name or attachBaseName(path),
        size = sz,
    }
    return true
end

local function joinPath(dir, name)
    if dir == "" then return name end
    if string.sub(dir, -1) == "/" then return dir .. name end
    return dir .. "/" .. name
end

local function homeDir()
    if noctalia.expandPath then
        local h = noctalia.expandPath("~")
        if type(h) == "string" and h ~= "" then return h end
    end
    if noctalia.getenv then
        local h = noctalia.getenv("HOME")
        if type(h) == "string" and h ~= "" then return h end
    end
    return "/"
end

-- 读取目录条目（隐藏文件不显示，最多 120 项，目录优先、名称不区分大小写排序）。
local function loadPickerDir(dir)
    pickerEntries = {}
    if dir == "" then return end
    local names = noctalia.listDir and noctalia.listDir(dir) or {}
    if type(names) ~= "table" then names = {} end
    local entries = {}
    local LIMIT = 120
    for _, n in ipairs(names) do
        if #entries >= LIMIT then break end
        if type(n) == "string" and n ~= "" and string.sub(n, 1, 1) ~= "." then
            local full = joinPath(dir, n)
            local info = noctalia.fileInfo and noctalia.fileInfo(full) or nil
            local isDir = type(info) == "table" and info.isDir == true
            entries[#entries + 1] = {
                name = n, path = full, isDir = isDir,
                size = (type(info) == "table" and tonumber(info.size)) or 0,
            }
        end
    end
    table.sort(entries, function(a, b)
        if a.isDir ~= b.isDir then return a.isDir == true end
        return string.lower(a.name) < string.lower(b.name)
    end)
    pickerEntries = entries
    pickerLoadedDir = dir
end

-- 通用胶囊按钮：iOS 风格圆角（radius = 高度/2），按下/hover 有材质高亮。
local function pillButton(opts)
    local h = opts.height or 30
    local hi = opts.hover and opts.hover[opts.key] or false
    local fill = opts.primary and (hi and P.blue or P.blue)
        or (hi and P.cardHi or P.fillSub)
    local fg = opts.primary and P.onBlue or (hi and P.text or P.text2)
    return ui.column({
        height = h, radius = h / 2, paddingH = opts.paddingH or 13,
        fill = fill, align = "center", justify = "center",
        tooltip = opts.tooltip,
        onClick = opts.onClick,
        onHover = opts.onHover,
    }, {
        ui.row({ gap = 5, align = "center" }, {
            opts.glyph and ui.glyph({ name = opts.glyph, size = opts.glyphSize or 14, color = fg }) or ui.box({ width = 0 }),
            ui.label({ text = opts.text, fontSize = opts.fontSize or 13, fontWeight = "semibold", color = fg }),
        }),
    })
end

-- 纯图标胶囊（同步/设置/返回/删除）
local function iconButton(opts)
    local hi = opts.hover and opts.hover[opts.key] or false
    local active = opts.active or false
    local fill = active and P.blue or (hi and P.cardHi or P.fillSub)
    local fg = active and P.onBlue or (hi and P.text or P.text2)
    return ui.column({
        width = opts.size or 32, height = opts.size or 32, radius = (opts.size or 32) / 2,
        fill = fill, align = "center", justify = "center",
        tooltip = opts.tooltip,
        onClick = opts.onClick,
        onHover = opts.onHover,
    }, {
        ui.glyph({ name = opts.glyph, size = opts.glyphSize or 16, color = fg }),
    })
end

-- ---------------- 顶部：iOS 大标题 + 状态副标题 ----------------

-- 按当前账号筛选过滤邮件列表："all" 返回全部，否则只留该账号条目。
local function scopedMails(list)
    local af = view.accountFilter or "all"
    if af == "all" then return list or {} end
    local out = {}
    for _, m in ipairs(list or {}) do
        if (m.account or "") == af then out[#out + 1] = m end
    end
    return out
end

local accountHover = {}
-- 账号切换胶囊：所有 + 各邮箱，选中项蓝底高亮。
-- 账号集合以 service 发布的 accountsConfig（accounts.json 真源）为准；
-- 只有账号列表尚未发布时才回退到 daemon 上报的别名/基线缓存。
local function accountLine()
    local af = view.accountFilter or "all"
    local chips = {}
    chips[#chips + 1] = pillButton({
        key = "acct-all", hover = accountHover, text = "所有",
        height = 26, paddingH = 12, fontSize = 12, primary = (af == "all"),
        onClick = function() sendAction("set_account", { account = "all" }) end,
        onHover = function(h) accountHover["acct-all"] = h and true or false end,
    })
    local ids, aliases = {}, {}
    if view.accountsReady then
        for _, a in ipairs(view.accountsConfig or {}) do
            local id = tostring(a.id or "")
            if id ~= "" then
                ids[#ids + 1] = id
                aliases[id] = tostring(a.alias or a.email or id)
            end
        end
    else
        for id, alias in pairs(view.accountAliases or {}) do
            ids[#ids + 1] = id
            aliases[id] = tostring(alias or id)
        end
        for id, _ in pairs(view.baselineByAccount or {}) do
            if aliases[id] == nil then
                ids[#ids + 1] = id
                aliases[id] = id
            end
        end
    end
    table.sort(ids)
    for _, id in ipairs(ids) do
        local alias = aliases[id] or id
        chips[#chips + 1] = pillButton({
            key = "acct-" .. id, hover = accountHover, text = alias,
            height = 26, paddingH = 12, fontSize = 12, primary = (af == id),
            onClick = function() sendAction("set_account", { account = id }) end,
            onHover = function(h) accountHover["acct-" .. id] = h and true or false end,
        })
    end
    return ui.row({ gap = 6, align = "center" }, chips)
end

-- 四色统计块：数字用语义色、标签用三级灰，样式参考本机
-- ufwManager/panel.luau:124-142 的 statChip（flexGrow 等分、圆角材质底）。
-- 每块可点击切换列表筛选，当前筛选块用颜色描边高亮。
local function statChip(filter, label, value, color)
    local active = (view.filter or "all") == filter
    return ui.column({
        key = "stat-" .. filter,
        flexGrow = 1, gap = 2, align = "center", justify = "center",
        fill = active and P.cardHi or P.card,
        radius = 10, paddingV = 7, paddingH = 4,
        onClick = function() sendAction("set_filter", { filter = filter }) end,
    }, {
        ui.label({ text = tostring(value or 0), fontSize = 17, fontWeight = "bold", color = color }),
        ui.label({ text = label, fontSize = 10, color = active and color or P.text3 }),
    })
end

local function statsLine()
    local af = view.accountFilter or "all"
    -- 总邮件数取服务器 EXISTS 报告：切换账号后只算该账号，未连接时兜底列表长度。
    local total = 0
    if af == "all" then
        for _, n in pairs(view.baselineByAccount or {}) do
            total = total + (tonumber(n) or 0)
        end
    else
        total = tonumber((view.baselineByAccount or {})[af]) or 0
    end
    local scoped = scopedMails(view.mails or {})
    if total == 0 then total = #scoped end
    -- 未读按逐封已读集合过滤后的实际条数（与"未读"筛选结果一致）。
    local unreadCount = 0
    for _, m in ipairs(scoped) do
        if m.unread ~= false then unreadCount = unreadCount + 1 end
    end
    -- 归档数：切换账号后用该账号的条目数；"所有"时用服务器总数。
    local sentN = #scopedMails(view.sentMails or {})
    local delN = #scopedMails(view.deletedMails or {})
    if af == "all" then
        sentN = math.max(tonumber(view.sentCount) or 0, sentN)
        delN = math.max(tonumber(view.deletedCount) or 0, delN)
    end
    return ui.row({ gap = 6 }, {
        statChip("all", "所有", total, P.blue),
        statChip("unread", "未读", unreadCount, P.orange),
        statChip("sent", "已发送", sentN, P.green),
        statChip("deleted", "已删除", delN, P.red),
    })
end

local headerHover = {}
local function header()
    local connected = statusConnected()
    local dotAlpha = 0.55 + 0.45 * math.abs(math.sin(pulse))

    local statusLine = ui.row({ gap = 7, align = "center" }, {
        ui.box({
            width = 7, height = 7, radius = 4,
            fill = connected and P.green or P.text3,
            opacity = connected and dotAlpha or 0.6,
        }),
        ui.label({
            text = (view.statusText ~= "" and view.statusText or "未连接"),
            fontSize = 12, color = connected and P.text2 or P.text3,
        }),
        ui.spacer({ flexGrow = 1 }),
    })

    local selectedCount = 0
    for _ in pairs(selectedKeys) do selectedCount = selectedCount + 1 end

    local actionChildren
    if selectMode then
        -- 多选模式：全选 / 删除选中(N) / 取消，作用于当前筛选下的可见列表。
        actionChildren = {
            pillButton({
                key = "selall", hover = headerHover, text = "全选", height = 30,
                paddingH = 10, fontSize = 12,
                tooltip = "全选当前列表",
                onClick = function()
                    for _, m in ipairs(filteredMails()) do
                        selectedKeys[tostring(m.account or "") .. ":" .. tostring(m.uid)] = true
                    end
                    render()
                end,
                onHover = function(h) headerHover.selall = h and true or false end,
            }),
            pillButton({
                key = "batchdel", hover = headerHover, text = "删除(" .. selectedCount .. ")",
                height = 30, primary = true, glyph = "trash", glyphSize = 13,
                paddingH = 10, fontSize = 12,
                tooltip = "删除选中的邮件",
                onClick = function()
                    local sels = {}
                    local archiveField = nil
                    if view.filter == "sent" then archiveField = "sentMails"
                    elseif view.filter == "deleted" then archiveField = "deletedMails" end
                    -- 用全选时记录的 key 反查当前列表，不再重新 filteredMails()：
                    -- 同步事件会在全选与删除之间刷新列表，重新过滤会漏掉多数选中项。
                    local byKey = {}
                    for _, list in ipairs({ view.mails, view.sentMails, view.deletedMails }) do
                        for _, m in ipairs(list or {}) do
                            byKey[tostring(m.account or "") .. ":" .. tostring(m.uid)] = m
                        end
                    end
                    for k in pairs(selectedKeys) do
                        local m = byKey[k]
                        if m then
                            sels[#sels + 1] = {
                                uid = tonumber(m.uid) or 0,
                                account = m.account or "",
                                key = type(m.key) == "string" and m.key or nil,
                                archive = m.archive and true or false,
                            }
                        end
                    end
                    if #sels > 0 then
                        sendAction("delete_batch", { selections = sels, archiveField = archiveField })
                    end
                    selectMode = false
                    selectedKeys = {}
                    render()
                end,
                onHover = function(h) headerHover.batchdel = h and true or false end,
            }),
            pillButton({
                key = "cancel", hover = headerHover, text = "取消", height = 30,
                paddingH = 10, fontSize = 12,
                onClick = function() selectMode = false; selectedKeys = {}; render() end,
                onHover = function(h) headerHover.cancel = h and true or false end,
            }),
        }
    else
        actionChildren = {
            iconButton({
                key = "sync", hover = headerHover, glyph = "refresh",
                glyphSize = 15, active = view.busy == true, tooltip = "立即同步",
                onClick = function() sendAction("sync") end,
                onHover = function(h) headerHover.sync = h and true or false end,
            }),
            iconButton({
                key = "compose", hover = headerHover, glyph = "pencil-plus",
                glyphSize = 15, tooltip = "新建邮件",
                onClick = function()
                    composeTo, composeSubject, composeBody = "", "", ""
                    composeAttachments = {}
                    -- 默认发件账号：当前筛选了某个账号就用它，否则用第一个账号。
                    local pick = ""
                    local af = view.accountFilter or "all"
                    if af ~= "all" then pick = af end
                    local valid = false
                    local list = view.accountsConfig or {}
                    for _, a in ipairs(list) do
                        if tostring(a.id or "") == pick then valid = true; break end
                    end
                    if not valid then pick = list[1] and tostring(list[1].id or "") or "" end
                    composeAccount = pick
                    composeKeySeq = composeKeySeq + 1
                    sendAction("set_view", { view = "compose" })
                end,
                onHover = function(h) headerHover.compose = h and true or false end,
            }),
            iconButton({
                key = "selmode", hover = headerHover, glyph = "list-check",
                glyphSize = 15, tooltip = "进入多选模式",
                onClick = function()
                    selectMode = true
                    selectedKeys = {}
                    selectFilterKey = tostring(view.filter or "all") .. "|"
                        .. tostring(view.accountFilter or "all")
                    render()
                end,
                onHover = function(h) headerHover.selmode = h and true or false end,
            }),
            iconButton({
                key = "acct", hover = headerHover, glyph = "users",
                glyphSize = 15, active = view.view == "accounts" or view.view == "accountEdit",
                tooltip = "管理邮箱账号",
                onClick = function() sendAction("set_view", { view = "accounts" }) end,
                onHover = function(h) headerHover.acct = h and true or false end,
            }),
        }
    end
    local actions = ui.row({ gap = 6, align = "center" }, actionChildren)

    -- 多选按钮与大标题保持同一行；右侧留 10px 空白让整组左移，
    -- 避免窄面板把最右侧的「取消」裁掉（不必另起一行）。
    local titleRow = ui.row({ gap = 8, align = "center" }, {
        ui.column({ gap = 2 }, {
            ui.label({ text = "邮件", fontSize = 26, fontWeight = "bold", color = P.text }),
            ui.label({ text = "EmailBird", fontSize = 11, color = P.text3 }),
        }),
        ui.spacer({ flexGrow = 1 }),
        actions,
        ui.box({ width = selectMode and 10 or 0 }),
    })

    -- macOS 质感：标题区与状态区用细分隔线分组，去掉外描边框。
    return ui.column({ gap = 12, paddingB = 14 }, {
        titleRow,
        ui.separator({ spacing = 0, color = P.separator }),
        statusLine,
        accountLine(),
        statsLine(),
    })
end

-- ---------------- 邮件列表（iOS 分组列表） ----------------

-- 当前筛选对应的主题色：与 statsLine 的四个统计块保持一致
-- （所有=蓝、未读=橙、已发送=绿、已删除=红）。
local function filterColor(filter)
    if filter == "unread" then return P.orange end
    if filter == "sent" then return P.green end
    if filter == "deleted" then return P.red end
    return P.blue
end

local rowHover = {}
local function mailRow(mail)
    local uid = tonumber(mail.uid) or 0
    local account = mail.account or ""
    local hoverKey = account .. ":" .. tostring(uid)
    local hovered = rowHover[hoverKey] or false
    local selected = selectedKeys[hoverKey] == true
    local from = common.senderName(mail.from)
    local subject = common.truncate(mail.subject or "(无主题)", 30)
    local unread = mail.unread ~= false
    local date = mail.date and common.formatDate(mail.date, false) or ""
    -- 账号标识：别名 + 邮箱地址（多账号下一眼可辨来源）。
    local alias = mail.alias or ""
    local email = mail.email or ""
    local accountLabel = alias
    if alias ~= "" and email ~= "" and alias ~= email then
        accountLabel = alias .. " · " .. common.truncate(email, 20)
    elseif accountLabel == "" then
        accountLabel = account
    end

    return ui.column({
        fill = (selectMode and selected) and P.cardHi
            or (hovered and P.cardHi or (unread and P.unreadBg or CLEAR)),
        radius = 12, paddingH = 14, paddingV = 11, gap = 5,
        onClick = function()
            if selectMode then
                selectedKeys[hoverKey] = not selected
                render()
            else
                sendAction("read", { uid = uid, account = account,
                    key = type(mail.key) == "string" and mail.key or nil,
                    archive = mail.archive and (type(mail.folder) == "string" and mail.folder or "deleted_list") or nil })
            end
        end,
        onHover = function(h) rowHover[hoverKey] = h and true or false end,
    }, {
        ui.row({ gap = 8, align = "center" }, {
            selectMode and ui.column({
                width = 16, height = 16, radius = 4,
                fill = selected and P.blue or CLEAR,
                border = selected and P.blue or P.separator, borderWidth = 2,
                align = "center", justify = "center",
            }, {
                selected and ui.glyph({ name = "check", size = 11, color = P.onBlue }) or ui.box({ width = 0 }),
            }) or ui.box({ width = 7, height = 7, radius = 4, fill = unread and P.blue or P.separator }),
            ui.label({ text = common.truncate(from, 15), fontSize = 14,
                       fontWeight = unread and "semibold" or nil,
                       color = unread and P.text or P.text2 }),
            ui.spacer({ flexGrow = 1 }),
            ui.label({ text = date, fontSize = 11,
                       fontWeight = unread and "semibold" or nil,
                       color = unread and P.blue or P.text3 }),
        }),
        -- 未读主题行：蓝色「新」徽标 + 加粗主题，与已读行形成明确层级。
        ui.row({ gap = 6, align = "center" }, {
            unread and ui.column({
                height = 17, radius = 5, paddingH = 5,
                fill = P.blue, align = "center", justify = "center",
            }, {
                ui.label({ text = "新", fontSize = 9, fontWeight = "bold", color = P.onBlue }),
            }) or ui.box({ width = 0 }),
            ui.label({ text = subject, fontSize = 13, flexGrow = 1,
                       fontWeight = unread and "bold" or nil,
                       color = unread and P.text or P.text3 }),
        }),
        -- 账号胶囊：小圆点跟随当前筛选色（所有蓝 / 未读橙 / 已发送绿 / 已删除红）。
        ui.row({ gap = 5, align = "center" }, {
            ui.box({ width = 5, height = 5, radius = 3, fill = filterColor(view.filter or "all") }),
            ui.label({ text = common.truncate(accountLabel, 34), fontSize = 10, color = P.text3 }),
        }),
    })
end

-- 固定高度滚动视口（本机已验证模式：
--   ufwManager/panel.luau:470-495 与 memeSearch/lib/EmojiGrid.luau:74-81）：
--   ui.scroll 要有滚动条，必须放在"外层 ui.column 给定确定 height + clip=true"里，
--   内层 flexGrow=1；外壳与 scroll 都显式 padding=0，否则默认内边距吃掉视口
--   高度导致底部被裁。emailBird 之前裸用 ui.scroll + 面板 height="content"，
--   父容器没有确定高度 → 滚动视口不成立 → 无滚动条、列表滚不动。
local function scrollViewport(rows, height, scrollKey)
    return ui.column({
        height = height, clip = true,
        padding = 0, paddingH = 0, paddingV = 0,
    }, {
        ui.scroll({
            key = scrollKey,
            flexGrow = 1, gap = 0,
            padding = 0, paddingH = 0, paddingV = 0,
        }, rows),
    })
end

-- 列表视口高度：每行含发件人/主题+「新」徽标/账号三行（paddingV 11、gap 5、
-- 徽标高 17、字号 14/13/10 ≈ 88u），按 90u/行计算，最多 5 行（5×90+8=458，
-- 配合 panel max_height=840 可完整容纳头部、未读提示、列表与底部提示）。
local MAIL_ROW_H = 90
local MAIL_LIST_MAX_ROWS = 5

-- 按当前筛选返回要显示的邮件列表。
-- all=全部（已读+未读）、unread=仅未读、sent=已发送、deleted=已删除。
filteredMails = function()
    local f = view.filter or "all"
    if f == "unread" then
        local out = {}
        for _, m in ipairs(scopedMails(view.mails or {})) do
            if m.unread ~= false then out[#out + 1] = m end
        end
        return out
    elseif f == "sent" then
        return scopedMails(view.sentMails or {})
    elseif f == "deleted" then
        return scopedMails(view.deletedMails or {})
    end
    return scopedMails(view.mails or {})
end

local EMPTY_TEXT = {
    all     = { "收件箱已清空", "新邮件会在这里出现，并触发通知" },
    unread  = { "没有未读邮件", "所有邮件都已读" },
    sent    = { "暂无已发送邮件", "回复邮件后会出现在这里" },
    deleted = { "暂无已删除邮件", "删除的邮件会出现在这里" },
}

local function listView()
    local mails = filteredMails()
    local children = { header() }
    -- 「所有」视图下若存在未读邮件，顶部给出未读提示 + 一键只看未读，
    -- 配合行内蓝色「新」徽标/底色，打开面板即可定位是哪几封新邮件。
    local scopedAll = scopedMails(view.mails or {})
    local unreadN = 0
    for _, m in ipairs(scopedAll) do
        if m.unread ~= false then unreadN = unreadN + 1 end
    end
    if (view.filter or "all") == "all" and unreadN > 0 then
        children[#children + 1] = ui.column({
            fill = P.unreadBg, radius = 10, paddingH = 12, paddingV = 8,
            onClick = function() sendAction("set_filter", { filter = "unread" }) end,
        }, {
            ui.row({ gap = 8, align = "center" }, {
                ui.box({ width = 7, height = 7, radius = 4, fill = P.blue }),
                ui.label({ text = "有 " .. unreadN .. " 封未读新邮件", fontSize = 12, fontWeight = "semibold", color = P.blue }),
                ui.spacer({ flexGrow = 1 }),
                ui.label({ text = "只看未读 ›", fontSize = 11, color = P.text2 }),
            }),
        })
    end
    if #mails == 0 then
        -- 空状态不撑满 flexGrow：面板 height="content" 时让它贴合内容，避免下方大片空白。
        local et = EMPTY_TEXT[view.filter or "all"] or EMPTY_TEXT.all
        -- 账号被删光时（允许 0 账号）给出引导，不再误显示"收件箱已清空"。
        if view.accountsReady and #(view.accountsConfig or {}) == 0 then
            et = { "尚未添加邮箱账号", "点击右上角账号图标进入账号管理添加" }
        end
        children[#children + 1] = ui.column({
            align = "center", justify = "center", paddingV = 28, gap = 12,
        }, {
            ui.glyph({ name = "mail-opened", size = 52, color = P.text3 }),
            ui.label({ text = et[1], fontSize = 17, fontWeight = "semibold", color = P.text }),
            ui.label({ text = et[2], fontSize = 12, color = P.text3 }),
        })
    else
        local groupRows = {}
        for i, mail in ipairs(mails) do
            groupRows[#groupRows + 1] = mailRow(mail)
            if i < #mails then
                groupRows[#groupRows + 1] = ui.separator({ spacing = 0, color = P.separator })
            end
        end
        local viewportH = math.min(#mails, MAIL_LIST_MAX_ROWS) * MAIL_ROW_H + 8
        children[#children + 1] = scrollViewport({
            ui.column({ fill = P.card, radius = 16, clip = true, paddingV = 2 }, groupRows),
        }, viewportH, "mail-list-scroll")
    end
    return children
end

-- ---------------- 详情视图 ----------------

local detailHover = {}
local function detailView()
    local uid = tonumber(view.selectedUid) or 0
    -- 删除命令在途：整块详情换成一个居中的旋转图层，避免按钮点了像卡死。
    if deletePending and uid == deletePendingUid
        and (deletePendingAccount == "" or (view.selectedAccount or "") == deletePendingAccount) then
        return {
            ui.column({ flexGrow = 1, align = "center", justify = "center", gap = 12 }, {
                ui.image({ path = spinnerPath(), width = 34, height = 34,
                    fit = "contain", rotation = deleteSpin }),
                ui.label({ text = "正在删除…", fontSize = 13, color = P.text2 }),
            }),
        }
    end
    local selAccount = view.selectedAccount or ""
    local subject, from, date, mailAccount, mailAlias, mailEmail = "", "", "", selAccount, "", ""
    local mailKey = ""
    local localBody = ""
    local localAttachments = nil
    local isArchive = false
    local localOnly = false
    -- 详情可能在任意筛选下打开：先把三个列表合并查找，归档条目（sent/deleted）
    -- 用它自带的 body 直接显示，不走 daemon 的 mail_body 事件。
    local sources = {}
    for _, m in ipairs(view.deletedMails or {}) do
        sources[#sources + 1] = { m = m, field = "deletedMails", folder = "deleted_list" }
    end
    for _, m in ipairs(view.sentMails or {}) do
        sources[#sources + 1] = { m = m, field = "sentMails", folder = "sent_list" }
    end
    for _, m in ipairs(view.mails or {}) do
        sources[#sources + 1] = { m = m }
    end
    local archiveField, archiveFolder = nil, nil
    for _, entry in ipairs(sources) do
        local m = entry.m
        local matchUid = tonumber(m.uid) == uid
        local matchAccount = (selAccount == "") or (m.account == selAccount)
        if matchUid and matchAccount then
            subject = m.subject or ""
            from = m.from or ""
            date = m.date and common.formatDate(m.date, true) or ""
            mailAccount = m.account or selAccount
            mailAlias = m.alias or ""
            mailEmail = m.email or ""
            if type(m.key) == "string" then mailKey = m.key end
            if m.archive then
                localBody = m.body or ""
                localAttachments = m.attachments or {}
                isArchive = true
                archiveField = entry.field
                archiveFolder = entry.folder
                -- 本地永久删除条目（EXPUNGE）已不在服务器 Trash/Sent，
                -- 不能按 uid 去归档文件夹删，否则会误删同 uid 的旧邮件。
                localOnly = m.localDeleted == true
            end
            break
        end
    end
    -- 附件列表：服务器邮件取 daemon 的 mail_attachments（须与当前 uid 匹配），
    -- 已发送归档取条目自身记录的附件（源文件路径，可直接再次打开）。
    local attList = {}
    if isArchive then
        attList = localAttachments or {}
    elseif tonumber(view.attachmentUid or 0) == uid
        and (view.attachmentAccount == nil or mailAccount == "" or view.attachmentAccount == mailAccount) then
        attList = view.attachments or {}
    end
    -- 正文三态：已拿到（可能为空） / 加载中；归档条目用自身 body。
    local bodyText
    if isArchive then
        -- 归档列表本身只有摘要；正文由 service 从 \Sent / \Trash 补取后走 mail_body。
        local liveBody = (view.bodyLoaded and view.bodyAccount == mailAccount) and (view.body or "") or ""
        bodyText = localBody ~= "" and localBody or liveBody
        bodyText = bodyText ~= "" and bodyText or "（无正文）"
    elseif view.bodyLoaded then
        bodyText = view.body ~= "" and view.body or "（无正文）"
    else
        bodyText = "（正在加载正文…）"
    end
    local accountLabel = mailAlias ~= "" and mailAlias or mailAccount
    if mailAlias ~= "" and mailEmail ~= "" and mailAlias ~= mailEmail then
        accountLabel = mailAlias .. " · " .. common.truncate(mailEmail, 22)
    end

    local nav = ui.row({ gap = 8, align = "center", paddingB = 12 }, {
        iconButton({
            key = "back", hover = detailHover, glyph = "chevron-left", glyphSize = 18,
            onClick = function() sendAction("back") end,
            onHover = function(h) detailHover.back = h and true or false end,
        }),
        ui.label({ text = "邮件详情", fontSize = 15, fontWeight = "semibold", color = P.text }),
        ui.spacer({ flexGrow = 1 }),
        pillButton({
            key = "reply", hover = detailHover, text = "回复", glyph = "reply", height = 32,
            primary = true,
            onClick = function()
                replyTo = from
                replySubject = "Re: " .. subject
                replyBody = ""
                replyAccount = mailAccount
                replyAttachments = {}
                replyKeySeq = replyKeySeq + 1
                sendAction("set_view", { view = "reply" })
            end,
            onHover = function(h) detailHover.reply = h and true or false end,
        }),
        iconButton({
            key = "del", hover = detailHover, glyph = "trash", glyphSize = 16,
            tooltip = "删除邮件",
            onClick = function()
                if deletePending then return end
                deletePending = true
                deletePendingUid = uid
                deletePendingAccount = mailAccount
                deleteStartAt = now()
                deleteSpin = 0
                panel.setNeedsFrameTick(true)
                if isArchive and archiveField then
                    -- 归档条目不在 INBOX：必须走 delete_archive。否则 daemon
                    -- 会按同一个 uid 删除收件箱邮件，再发 deleted 事件让
                    -- “已删除”列表越删越多。
                    sendAction("delete_archive", { uid = uid, account = mailAccount,
                        field = archiveField, folder = archiveFolder,
                        localOnly = localOnly })
                else
                    sendAction("delete", { uid = uid, account = mailAccount,
                        key = mailKey ~= "" and mailKey or nil })
                end
                render()
            end,
            onHover = function(h) detailHover.del = h and true or false end,
        }),
    })

    local meta = ui.column({ fill = P.card, radius = 16, padding = 14, gap = 8 }, {
        ui.label({ text = subject ~= "" and subject or "(无主题)", fontSize = 17, fontWeight = "bold", color = P.text }),
        -- 来源邮箱标识：别名 + 邮箱地址。
        ui.row({ gap = 5, align = "center" }, {
            ui.box({ width = 6, height = 6, radius = 3, fill = P.blue }),
            ui.label({ text = "来自 " .. common.truncate(accountLabel, 40), fontSize = 11, color = P.text2 }),
        }),
        ui.separator({ spacing = 0, color = P.separator }),
        ui.row({ gap = 8, align = "center" }, {
            ui.column({ width = 30, height = 30, radius = 15, fill = P.blue, align = "center", justify = "center" }, {
                ui.label({ text = string.upper(string.sub(from, 1, 1)), fontSize = 13, fontWeight = "bold", color = P.onBlue }),
            }),
            ui.column({ gap = 2, flexGrow = 1 }, {
                ui.label({ text = common.senderName(from), fontSize = 13, fontWeight = "semibold", color = P.text }),
                ui.label({ text = common.truncate(from, 34), fontSize = 11, color = P.text3 }),
            }),
            ui.label({ text = date, fontSize = 11, color = P.text3 }),
        }),
    })

    local cardChildren = {
        ui.label({ text = bodyText, fontSize = 14, color = P.text }),
        -- 正文图片（从 HTML part 提取并下载到本地）：小图标排成一行
        (function()
            local imgs = view.images or {}
            if #imgs == 0 then return ui.box({ height = 0 }) end
            local cells = {}
            for i, im in ipairs(imgs) do
                if im.path and i <= 8 then
                    cells[#cells + 1] = ui.image({
                        path = im.path, width = 40, height = 40,
                        radius = 6, fit = "contain",
                    })
                end
            end
            if #cells == 0 then return ui.box({ height = 0 }) end
            return ui.row({ gap = 8 }, cells)
        end)(),
    }
    if #attList > 0 then
        cardChildren[#cardChildren + 1] = ui.separator({ spacing = 0, color = P.separator })
        cardChildren[#cardChildren + 1] = ui.row({ gap = 6, align = "center" }, {
            ui.box({ width = 6, height = 6, radius = 3, fill = P.blue }),
            ui.label({ text = "附件 (" .. tostring(#attList) .. ")", fontSize = 12, fontWeight = "semibold", color = P.text2 }),
        })
        for i, att in ipairs(attList) do
            local idx = tonumber(att.index) or (i - 1)
            local name = tostring(att.name or ("附件" .. tostring(i)))
            local mime = tostring(att.mime or "")
            local metaLine = common.formatSize(att.size) .. (mime ~= "" and (" · " .. mime) or "")
            local busy = view.attachmentBusy ~= nil and tonumber(view.attachmentBusy) == idx
            local rowChildren = {
                ui.box({ width = 6, height = 6, radius = 3, fill = P.text3 }),
                ui.column({ gap = 1, flexGrow = 1 }, {
                    ui.label({ text = common.truncate(name, 24), fontSize = 13, fontWeight = "semibold", color = P.text }),
                    ui.label({ text = metaLine, fontSize = 10, color = P.text3 }),
                }),
            }
            -- 归档条目仅当源文件路径存在时才给打开按钮（删除的邮件无本地文件）。
            local canOpen = (not isArchive) or (type(att.path) == "string" and att.path ~= "")
            if canOpen then
                rowChildren[#rowChildren + 1] = pillButton({
                    key = "attopen-" .. tostring(idx), hover = detailHover,
                    text = busy and "保存中…" or "打开", height = 26, paddingH = 10, fontSize = 11,
                    primary = true,
                    tooltip = "保存到本地并打开",
                    onClick = function()
                        if view.attachmentBusy ~= nil then return end
                        sendAction("open_attachment", {
                            index = idx, name = name,
                            path = isArchive and att.path or nil,
                        })
                    end,
                    onHover = function(h) detailHover["attopen-" .. tostring(idx)] = h and true or false end,
                })
                rowChildren[#rowChildren + 1] = pillButton({
                    key = "attdir-" .. tostring(idx), hover = detailHover,
                    text = "目录", height = 26, paddingH = 10, fontSize = 11,
                    tooltip = "保存到本地并打开所在文件夹",
                    onClick = function()
                        if view.attachmentBusy ~= nil then return end
                        sendAction("save_attachment", {
                            index = idx, name = name,
                            path = isArchive and att.path or nil,
                        })
                    end,
                    onHover = function(h) detailHover["attdir-" .. tostring(idx)] = h and true or false end,
                })
            end
            cardChildren[#cardChildren + 1] = ui.row({ gap = 8, align = "center" }, rowChildren)
        end
    end

    return {
        nav, meta,
        scrollViewport({
            ui.column({ fill = P.card, radius = 16, padding = 14, gap = 12 }, cardChildren),
        }, 300, "mail-detail-scroll-" .. tostring(detailScrollSeq)),
        -- 正文固定视口 300u：长正文可滚动，短正文也不塌
    }
end

-- ---------------- 回复视图（iOS 表单风格） ----------------

local replyHover = {}
local function field(labelText, inputKey, value, placeholder, onChange)
    return ui.row({ gap = 12, align = "center", paddingH = 14, paddingV = 10 }, {
        ui.label({ text = labelText, fontSize = 13, color = P.text2, width = 46 }),
        ui.input({
            key = inputKey, value = value, placeholder = placeholder,
            fontSize = 14, frameVisible = false, flexGrow = 1,
            onChange = onChange,
        }),
    })
end

-- ---------------- 新建邮件视图 ----------------

local composeHover = {}
-- 新建/回复共用的附件区：已选附件列表 + 移除 + 「添加附件」入口。
local function attachmentsCard(target, hover)
    local list = pendingList(target)
    local count, total = #list, pendingTotal(list)
    local rows = {
        ui.row({ gap = 8, align = "center", paddingH = 14, paddingV = 10 }, {
            ui.label({ text = "附件", fontSize = 13, color = P.text2, width = 46 }),
            ui.label({
                text = count > 0 and (tostring(count) .. " 个 · " .. common.formatSize(total)) or "未添加",
                fontSize = 12, color = P.text3,
            }),
            ui.spacer({ flexGrow = 1 }),
            pillButton({
                key = "addatt", hover = hover, text = "添加附件", glyph = "plus",
                glyphSize = 12, height = 28, paddingH = 11, fontSize = 12,
                onClick = function()
                    pickerTarget = target
                    pickerSelected = {}
                    pickerNotice = ""
                    pickerDir = ""
                    pickerLoadedDir = ""
                    sendAction("set_view", { view = "attachPick" })
                end,
                onHover = function(h) hover.addatt = h and true or false end,
            }),
        }),
    }
    for i, att in ipairs(list) do
        rows[#rows + 1] = ui.separator({ spacing = 0, color = P.separator })
        rows[#rows + 1] = ui.row({ gap = 8, align = "center", paddingH = 14, paddingV = 8 }, {
            ui.box({ width = 6, height = 6, radius = 3, fill = P.blue }),
            ui.column({ gap = 1, flexGrow = 1 }, {
                ui.label({ text = common.truncate(att.name, 24), fontSize = 12, fontWeight = "semibold", color = P.text }),
                ui.label({ text = common.formatSize(att.size), fontSize = 10, color = P.text3 }),
            }),
            pillButton({
                key = "rmatt-" .. tostring(i), hover = hover, text = "移除",
                height = 24, paddingH = 9, fontSize = 11,
                onClick = function()
                    local l = pendingList(target)
                    table.remove(l, i)
                    render()
                end,
                onHover = function(h) hover["rmatt-" .. tostring(i)] = h and true or false end,
            }),
        })
    end
    rows[#rows + 1] = ui.separator({ spacing = 0, color = P.separator })
    rows[#rows + 1] = ui.row({ paddingH = 14, paddingV = 8 }, {
        ui.label({ text = "单个 ≤10MB，总计 ≤20MB，最多 10 个", fontSize = 10, color = P.text3 }),
    })
    return ui.column({ fill = P.card, radius = 16, clip = true }, rows)
end
local function composeView()
    local list = view.accountsConfig or {}
    local selected = tostring(composeAccount or "")
    local selAcct = nil
    for _, a in ipairs(list) do
        if tostring(a.id or "") == selected then selAcct = a; break end
    end
    -- 账号被删除/首次进入：回落到第一个可用账号。
    if not selAcct and #list > 0 then
        selAcct = list[1]
        selected = tostring(selAcct.id or "")
        composeAccount = selected
    end

    local nav = ui.row({ gap = 8, align = "center", paddingB = 12 }, {
        iconButton({
            key = "back", hover = composeHover, glyph = "chevron-left", glyphSize = 18,
            onClick = function() sendAction("back") end,
            onHover = function(h) composeHover.back = h and true or false end,
        }),
        ui.label({ text = "新建邮件", fontSize = 15, fontWeight = "semibold", color = P.text }),
        ui.spacer({ flexGrow = 1 }),
        pillButton({
            key = "send", hover = composeHover, text = "发送", glyph = "send", height = 32,
            primary = true,
            onClick = function()
                local paths = {}
                for _, a in ipairs(composeAttachments) do paths[#paths + 1] = a.path end
                sendAction("compose", {
                    to = composeTo, subject = composeSubject,
                    body = composeBody, account = composeAccount,
                    attachments = paths,
                })
            end,
            onHover = function(h) composeHover.send = h and true or false end,
        }),
    })

    -- 发件账号选择：多账号下明确用哪个邮箱发出（与列表账号胶囊一致）。
    local acctChips = {}
    if #list == 0 then
        acctChips[#acctChips + 1] = ui.label({
            text = "尚未配置邮箱账号，请先到右上角账号管理添加。", fontSize = 12, color = P.text3,
        })
    else
        for _, a in ipairs(list) do
            local aid = tostring(a.id or "")
            local alias = tostring(a.alias or "")
            local email = tostring(a.email or "")
            local label = alias ~= "" and alias or (email ~= "" and email or aid)
            acctChips[#acctChips + 1] = pillButton({
                key = "ca-" .. aid, hover = composeHover, text = common.truncate(label, 14),
                height = 26, paddingH = 12, fontSize = 12, primary = (selected == aid),
                onClick = function() composeAccount = aid; render() end,
                onHover = function(h) composeHover["ca-" .. aid] = h and true or false end,
            })
        end
    end

    local form = ui.column({ fill = P.card, radius = 16, clip = true }, {
        ui.row({ gap = 12, align = "center", paddingH = 14, paddingV = 10 }, {
            ui.label({ text = "发件账号", fontSize = 13, color = P.text2, width = 46 }),
            ui.row({ gap = 6, align = "center", flexGrow = 1 }, acctChips),
        }),
        ui.separator({ spacing = 0, color = P.separator }),
        field("收件人", "composeTo_" .. composeKeySeq, composeTo, "收件人地址", function(v) composeTo = v end),
        ui.separator({ spacing = 0, color = P.separator }),
        field("主题", "composeSubject_" .. composeKeySeq, composeSubject, "主题", function(v) composeSubject = v end),
    })

    return {
        nav, form,
        ui.input({
            -- 动态 key：每次点新建换新 key，保证是全新空框。
            key = "composeBody_" .. composeKeySeq, value = composeBody, placeholder = "输入邮件正文…",
            fontSize = 14, multiline = true, height = 200,
            onChange = function(v) composeBody = v end,
        }),
        attachmentsCard("compose", composeHover),
    }
end

local function replyView()
    local nav = ui.row({ gap = 8, align = "center", paddingB = 12 }, {
        iconButton({
            key = "back", hover = replyHover, glyph = "chevron-left", glyphSize = 18,
            onClick = function() sendAction("back") end,
            onHover = function(h) replyHover.back = h and true or false end,
        }),
        ui.label({ text = "回复邮件", fontSize = 15, fontWeight = "semibold", color = P.text }),
        ui.spacer({ flexGrow = 1 }),
        pillButton({
            key = "send", hover = replyHover, text = "发送", glyph = "send", height = 32,
            primary = true,
            onClick = function()
                if replyBody == "" then return end
                local paths = {}
                for _, a in ipairs(replyAttachments) do paths[#paths + 1] = a.path end
                sendAction("reply", {
                    to = replyTo, subject = replySubject, body = replyBody,
                    account = replyAccount, attachments = paths,
                })
            end,
            onHover = function(h) replyHover.send = h and true or false end,
        }),
    })

    local form = ui.column({ fill = P.card, radius = 16, clip = true }, {
        field("收件人", "replyTo", replyTo, "收件人地址", function(v) replyTo = v end),
        ui.separator({ spacing = 0, color = P.separator }),
        field("主题", "replySubject", replySubject, "主题", function(v) replySubject = v end),
    })

    return {
        nav, form,
        ui.input({
            -- 动态 key：每次点回复换新 key，保证是全新空框；value 仅作初始值。
            key = "replyBody_" .. replyKeySeq, value = replyBody, placeholder = "输入回复内容…",
            -- multiline=true：自动换行 + 垂直滚动，Enter 插入换行；面板为 content 高度，
            -- 所以给显式 height 而非只靠 flexGrow，编辑区才有确定高度（官方 multiline 章节）。
            fontSize = 14, multiline = true, height = 200,
            onChange = function(v) replyBody = v end,
        }),
        attachmentsCard("reply", replyHover),
    }
end

-- ---------------- 账号管理视图 ----------------

local function accountsView()
    local nav = ui.row({ gap = 8, align = "center", paddingB = 12 }, {
        iconButton({
            key = "acctback", hover = acctHover, glyph = "chevron-left", glyphSize = 18,
            onClick = function() sendAction("back") end,
            onHover = function(h) acctHover.acctback = h and true or false end,
        }),
        ui.label({ text = "邮箱账号", fontSize = 15, fontWeight = "semibold", color = P.text }),
        ui.spacer({ flexGrow = 1 }),
        pillButton({
            key = "acctnew", hover = acctHover, text = "新增", glyph = "plus", height = 30,
            primary = true,
            onClick = function() resetAcctForm(); sendAction("account_new") end,
            onHover = function(h) acctHover.acctnew = h and true or false end,
        }),
    })

    local children = { nav }
    local list = view.accountsConfig or {}
    if #list == 0 then
        children[#children + 1] = ui.label({
            text = "尚无账号，点击「新增」添加邮箱。", fontSize = 13, color = P.text2,
        })
    end
    for i, a in ipairs(list) do
        local aid = tostring(a.id or "")
        children[#children + 1] = ui.column({
            fill = P.card, radius = 14, paddingH = 14, paddingV = 12, gap = 6,
        }, {
            ui.row({ gap = 8, align = "center" }, {
                ui.box({ width = 7, height = 7, radius = 4, fill = P.blue }),
                ui.label({ text = tostring(a.alias or aid), fontSize = 14, fontWeight = "semibold", color = P.text }),
                ui.label({ text = tostring(a.protocol or "imap"):upper(), fontSize = 10, color = P.text3 }),
                ui.spacer({ flexGrow = 1 }),
                pillButton({
                    key = "edit-" .. aid, hover = acctHover, text = "编辑", height = 26,
                    onClick = function()
                        -- 用脱敏列表预填；授权码留空，保存时保留原值。
                        resetAcctForm()
                        acctForm.id = aid
                        acctForm.alias = tostring(a.alias or "")
                        acctForm.email = tostring(a.email or "")
                        acctForm.protocol = tostring(a.protocol or "imap")
                        acctForm.preset = tostring(a.preset or "custom")
                        acctForm.imap_host = tostring(a.imap_host or "")
                        acctForm.imap_port = tostring(a.imap_port or "993")
                        acctForm.smtp_host = tostring(a.smtp_host or "")
                        acctForm.smtp_port = tostring(a.smtp_port or "465")
                        acctForm.pop3_host = tostring(a.pop3_host or "")
                        acctForm.pop3_port = tostring(a.pop3_port or "995")
                        acctForm.days = tostring(a.days or "7")
                        acctForm.insecure_tls = (a.insecure_tls == true or tonumber(a.insecure_tls) == 1)
                        sendAction("account_edit", { id = aid })
                    end,
                    onHover = function(h) acctHover["edit-" .. aid] = h and true or false end,
                }),
                iconButton({
                    key = "del-" .. aid, hover = acctHover, glyph = "trash", glyphSize = 14,
                    tooltip = "删除该账号",
                    onClick = function() sendAction("account_delete", { id = aid }) end,
                    onHover = function(h) acctHover["del-" .. aid] = h and true or false end,
                }),
            }),
            ui.row({ gap = 6, align = "center" }, {
                ui.label({ text = tostring(a.email or ""), fontSize = 12, color = P.text2 }),
                ui.label({
                    text = a.passwordSet and "· 授权码已设置" or "· 未设置授权码",
                    fontSize = 11, color = a.passwordSet and P.green or P.text3,
                }),
            }),
        })
    end
    children[#children + 1] = ui.label({
        text = "说明：在此修改账号会保存到 accounts.json 并自动重启后台连接。授权码留空表示不修改。",
        fontSize = 11, color = P.text3,
    })
    return children
end

local function accountEditView()
    local editing = (view.accountEditId or "") ~= ""
    local nav = ui.row({ gap = 8, align = "center", paddingB = 12 }, {
        iconButton({
            key = "aebback", hover = acctHover, glyph = "chevron-left", glyphSize = 18,
            onClick = function() sendAction("account_cancel") end,
            onHover = function(h) acctHover.aebback = h and true or false end,
        }),
        ui.label({
            text = editing and "编辑账号" or "新增账号",
            fontSize = 15, fontWeight = "semibold", color = P.text,
        }),
        ui.spacer({ flexGrow = 1 }),
        pillButton({
            key = "aebsave", hover = acctHover, text = "保存", glyph = "check", height = 32,
            primary = true,
            onClick = function()
                sendAction("account_save", {
                    id = acctForm.id, originalId = view.accountEditId or "",
                    alias = acctForm.alias, email = acctForm.email,
                    password = acctForm.password, protocol = acctForm.protocol,
                    preset = acctForm.preset, imap_host = acctForm.imap_host,
                    imap_port = acctForm.imap_port, smtp_host = acctForm.smtp_host,
                    smtp_port = acctForm.smtp_port, pop3_host = acctForm.pop3_host,
                    pop3_port = acctForm.pop3_port, days = acctForm.days,
                    insecure_tls = acctForm.insecure_tls,
                })
            end,
            onHover = function(h) acctHover.aebsave = h and true or false end,
        }),
    })

    local protocolOptions = { "imap", "pop3" }
    -- 与 service.luau PRESETS 保持一致（测试脚本会逐项比对两端主机与端口）。
    local PANEL_PRESETS = {
        ["126"] = { imap = "imap.126.com", imap_port = 993, pop3 = "pop.126.com", pop3_port = 995, smtp = "smtp.126.com", smtp_port = 465 },
        ["163"] = { imap = "imap.163.com", imap_port = 993, pop3 = "pop.163.com", pop3_port = 995, smtp = "smtp.163.com", smtp_port = 465 },
        yeah = { imap = "imap.yeah.net", imap_port = 993, pop3 = "pop.yeah.net", pop3_port = 995, smtp = "smtp.yeah.net", smtp_port = 465 },
        qq = { imap = "imap.qq.com", imap_port = 993, pop3 = "pop.qq.com", pop3_port = 995, smtp = "smtp.qq.com", smtp_port = 465 },
        gmail = { imap = "imap.gmail.com", imap_port = 993, pop3 = "pop.gmail.com", pop3_port = 995, smtp = "smtp.gmail.com", smtp_port = 465 },
        outlook = { imap = "outlook.office365.com", imap_port = 993, pop3 = "outlook.office365.com", pop3_port = 995, smtp = "smtp.office365.com", smtp_port = 587 },
        icloud = { imap = "imap.mail.me.com", imap_port = 993, pop3 = "", pop3_port = 995, smtp = "smtp.mail.me.com", smtp_port = 587 },
        yahoo = { imap = "imap.mail.yahoo.com", imap_port = 993, pop3 = "pop.mail.yahoo.com", pop3_port = 995, smtp = "smtp.mail.yahoo.com", smtp_port = 465 },
        sina = { imap = "imap.sina.com", imap_port = 993, pop3 = "pop.sina.com", pop3_port = 995, smtp = "smtp.sina.com", smtp_port = 465 },
        aliyun = { imap = "imap.aliyun.com", imap_port = 993, pop3 = "pop3.aliyun.com", pop3_port = 995, smtp = "smtp.aliyun.com", smtp_port = 465 },
        sohu = { imap = "imap.sohu.com", imap_port = 993, pop3 = "pop.sohu.com", pop3_port = 995, smtp = "smtp.sohu.com", smtp_port = 465 },
        ["189"] = { imap = "imap.189.cn", imap_port = 993, pop3 = "pop.189.cn", pop3_port = 995, smtp = "smtp.189.cn", smtp_port = 465 },
        zoho = { imap = "imap.zoho.com", imap_port = 993, pop3 = "pop.zoho.com", pop3_port = 995, smtp = "smtp.zoho.com", smtp_port = 465 },
        fastmail = { imap = "imap.fastmail.com", imap_port = 993, pop3 = "pop.fastmail.com", pop3_port = 995, smtp = "smtp.fastmail.com", smtp_port = 465 },
    }
    local presetOptions = {
        { key = "auto", label = "自动（按邮箱）" },
        { key = "custom", label = "自定义" },
        { key = "126", label = "126 邮箱" },
        { key = "163", label = "163 邮箱" },
        { key = "yeah", label = "网易 Yeah 邮箱" },
        { key = "qq", label = "QQ 邮箱" },
        { key = "gmail", label = "Gmail" },
        { key = "outlook", label = "Outlook / Hotmail" },
        { key = "icloud", label = "iCloud 邮箱（仅 IMAP）" },
        { key = "yahoo", label = "Yahoo 邮箱" },
        { key = "sina", label = "新浪邮箱" },
        { key = "aliyun", label = "阿里云邮箱" },
        { key = "sohu", label = "搜狐邮箱" },
        { key = "189", label = "189 邮箱" },
        { key = "zoho", label = "Zoho 邮箱" },
        { key = "fastmail", label = "Fastmail" },
    }
    local presetLabels, presetKeys = {}, {}
    for i, x in ipairs(presetOptions) do presetLabels[i] = x.label; presetKeys[i] = x.key end
    local protocolIdx, presetIdx = 0, 0
    for i, x in ipairs(protocolOptions) do if x == acctForm.protocol then protocolIdx = i - 1 end end
    for i, x in ipairs(presetOptions) do if x.key == acctForm.preset then presetIdx = i - 1 end end

    local form = ui.column({ fill = P.card, radius = 16, clip = true }, {
        field("显示名", "aeAlias", acctForm.alias, "账号名称，如 QQ邮箱（留空用邮箱）", function(v) acctForm.alias = v end),
        ui.separator({ spacing = 0, color = P.separator }),
        field("邮箱", "aeEmail", acctForm.email, "you@example.com", function(v) acctForm.email = v end),
        ui.separator({ spacing = 0, color = P.separator }),
        field("授权码", "aePwd", acctForm.password, editing and "留空=保留原授权码" or "授权码 / 应用密码", function(v) acctForm.password = v end),
        ui.separator({ spacing = 0, color = P.separator }),
        ui.row({ gap = 12, align = "center", paddingH = 14, paddingV = 10 }, {
            ui.label({ text = "协议", fontSize = 13, color = P.text2, width = 46 }),
            ui.select({
                options = protocolOptions, selectedIndex = protocolIdx,
                controlSize = "sm", flexGrow = 1,
                onChange = function(i) acctForm.protocol = protocolOptions[(tonumber(i) or 0) + 1] or "imap" end,
            }),
        }),
        ui.separator({ spacing = 0, color = P.separator }),
        ui.row({ gap = 12, align = "center", paddingH = 14, paddingV = 10 }, {
            ui.label({ text = "预设", fontSize = 13, color = P.text2, width = 46 }),
            ui.select({
                options = presetLabels, selectedIndex = presetIdx,
                controlSize = "sm", flexGrow = 1,
                onChange = function(i)
                    local key = presetKeys[(tonumber(i) or 0) + 1] or "custom"
                    acctForm.preset = key
                    -- 选中预设时同步回填主机/端口；自动/自定义清空主机交由后端按域名解析或手填。
                    local ph = PANEL_PRESETS[key]
                    if ph then
                        acctForm.imap_host, acctForm.imap_port = ph.imap, tostring(ph.imap_port)
                        acctForm.smtp_host, acctForm.smtp_port = ph.smtp, tostring(ph.smtp_port)
                        acctForm.pop3_host, acctForm.pop3_port = ph.pop3 or "", tostring(ph.pop3_port or 995)
                    else
                        acctForm.imap_host, acctForm.imap_port = "", "993"
                        acctForm.smtp_host, acctForm.smtp_port = "", "465"
                        acctForm.pop3_host, acctForm.pop3_port = "", "995"
                    end
                    render()
                end,
            }),
        }),
        ui.separator({ spacing = 0, color = P.separator }),
        field("IMAP", "aeImap", acctForm.imap_host, "imap.example.com", function(v) acctForm.imap_host = v end),
        ui.separator({ spacing = 0, color = P.separator }),
        field("IMAP端口", "aeImapPort", acctForm.imap_port, "993", function(v) acctForm.imap_port = v end),
        ui.separator({ spacing = 0, color = P.separator }),
        field("SMTP", "aeSmtp", acctForm.smtp_host, "smtp.example.com", function(v) acctForm.smtp_host = v end),
        ui.separator({ spacing = 0, color = P.separator }),
        field("SMTP端口", "aeSmtpPort", acctForm.smtp_port, "465", function(v) acctForm.smtp_port = v end),
        ui.separator({ spacing = 0, color = P.separator }),
        field("POP3", "aePop3", acctForm.pop3_host, "pop.example.com（可选）", function(v) acctForm.pop3_host = v end),
        ui.separator({ spacing = 0, color = P.separator }),
        field("POP3端口", "aePop3Port", acctForm.pop3_port, "995", function(v) acctForm.pop3_port = v end),
        ui.separator({ spacing = 0, color = P.separator }),
        field("天数", "aeDays", acctForm.days, "7", function(v) acctForm.days = v end),
    })
    return {
        nav, form,
        ui.label({
            text = "预设会自动填服务器（126 / 163 / QQ / Gmail / Outlook / Hotmail / iCloud 等）；iCloud 仅支持 IMAP；自定义请显式填写地址与端口。",
            fontSize = 11, color = P.text3,
        }),
    }
end

-- ---------------- 通知条：每条通知只显示一次 ----------------
-- 新通知在当前面板会话内常驻显示（不按时间消失）；关闭后重新打开弹窗则不再显示，
-- 直到 service 再次产生新通知（noticeSeq 变化）。依据：左下角提示"正常显示一次
-- 就可以"，避免旧提示（如"已删除账号"）每次打开弹窗都出现。
local noticeShowing = false
local seenNoticeKey = ""

local function parentDirOf(dir)
    if dir == "" or dir == "/" then return "/" end
    local d = string.gsub(dir, "/+$", "")
    local p = string.match(d, "^(.*)/[^/]+$")
    if not p or p == "" then return "/" end
    return p
end

-- 面板内文件选择器视图：浏览目录、多选文件，确认后加入待发送附件列表。
local function attachPickView()
    local home = homeDir()
    if pickerDir == "" then pickerDir = home end
    if pickerLoadedDir ~= pickerDir then loadPickerDir(pickerDir) end
    local target = (pickerTarget == "reply") and "reply" or "compose"
    local pending = pendingList(target)
    local pendingCount, pendingSize = #pending, pendingTotal(pending)
    local selectedCount, selectedSize = 0, 0
    for _, e in pairs(pickerSelected) do
        selectedCount = selectedCount + 1
        selectedSize = selectedSize + (tonumber(e.size) or 0)
    end

    local function toggleFile(entry)
        if pickerSelected[entry.path] then
            pickerSelected[entry.path] = nil
            pickerNotice = ""
            render()
            return
        end
        local sz = tonumber(entry.size) or 0
        if pendingCount + selectedCount >= MAX_ATTACH_COUNT then
            pickerNotice = "附件最多 " .. MAX_ATTACH_COUNT .. " 个"
        elseif sz > MAX_ATTACH_SIZE then
            pickerNotice = "单个附件不能超过 10MB：" .. common.truncate(entry.name, 18)
        elseif pendingSize + selectedSize + sz > MAX_ATTACH_TOTAL then
            pickerNotice = "附件总大小不能超过 20MB"
        else
            pickerSelected[entry.path] = { path = entry.path, name = entry.name, size = sz }
            pickerNotice = ""
        end
        render()
    end

    local function finishPick()
        local err = nil
        local keys = {}
        for path in pairs(pickerSelected) do keys[#keys + 1] = path end
        table.sort(keys)
        for _, path in ipairs(keys) do
            local e = pickerSelected[path]
            local ok, why = addPendingAttachment(target, e.path, e.name, e.size)
            if not ok then
                err = why
                break
            end
            pickerSelected[path] = nil
        end
        if err then
            pickerNotice = err
            render()
            return
        end
        pickerNotice = ""
        pickerSelected = {}
        sendAction("set_view", { view = target })
    end

    local nav = ui.row({ gap = 8, align = "center", paddingB = 12 }, {
        iconButton({
            key = "pkback", hover = pickerHover, glyph = "chevron-left", glyphSize = 18,
            onClick = function()
                pickerSelected = {}
                pickerNotice = ""
                sendAction("set_view", { view = target })
            end,
            onHover = function(h) pickerHover.pkback = h and true or false end,
        }),
        ui.label({ text = "选择附件", fontSize = 15, fontWeight = "semibold", color = P.text }),
        ui.spacer({ flexGrow = 1 }),
        pillButton({
            key = "pkdone", hover = pickerHover,
            text = selectedCount > 0 and ("添加(" .. selectedCount .. ")") or "添加",
            glyph = "check", glyphSize = 13, height = 32, primary = selectedCount > 0,
            onClick = finishPick,
            onHover = function(h) pickerHover.pkdone = h and true or false end,
        }),
    })

    -- 常用目录快捷入口（仅显示存在的目录）。
    local shortcuts = {
        { label = "主目录", path = home },
        { label = "下载", path = joinPath(home, "Downloads") },
        { label = "文档", path = joinPath(home, "Documents") },
        { label = "桌面", path = joinPath(home, "Desktop") },
    }
    local shortcutChips = {}
    for _, sc in ipairs(shortcuts) do
        local info = noctalia.fileInfo and noctalia.fileInfo(sc.path) or nil
        if type(info) == "table" and info.isDir == true then
            local active = pickerDir == sc.path
            shortcutChips[#shortcutChips + 1] = pillButton({
                key = "pk-" .. sc.label, hover = pickerHover, text = sc.label,
                height = 26, paddingH = 11, fontSize = 11, primary = active,
                onClick = function()
                    pickerDir = sc.path
                    pickerNotice = ""
                    render()
                end,
                onHover = function(h) pickerHover["pk-" .. sc.label] = h and true or false end,
            })
        end
    end

    local pathRow = ui.row({ gap = 8, align = "center", paddingH = 12, paddingV = 8 }, {
        pillButton({
            key = "pkup", hover = pickerHover, text = "上级", height = 24, paddingH = 9, fontSize = 11,
            onClick = function()
                local up = parentDirOf(pickerDir)
                if up ~= pickerDir then
                    pickerDir = up
                    pickerNotice = ""
                    render()
                end
            end,
            onHover = function(h) pickerHover.pkup = h and true or false end,
        }),
        ui.column({ flexGrow = 1 }, {
            ui.label({ text = common.truncate(pickerDir, 36), fontSize = 11, color = P.text2 }),
        }),
    })

    local rows = {}
    if #pickerEntries == 0 then
        rows[#rows + 1] = ui.row({ paddingH = 14, paddingV = 18, align = "center", justify = "center" }, {
            ui.label({ text = "此文件夹为空（或仅含隐藏文件）", fontSize = 12, color = P.text3 }),
        })
    else
        for i, e in ipairs(pickerEntries) do
            local selected = pickerSelected[e.path] ~= nil
            local marker
            if e.isDir then
                marker = ui.column({
                    width = 20, height = 20, radius = 6, fill = P.fillSub,
                    align = "center", justify = "center",
                }, { ui.label({ text = "›", fontSize = 14, fontWeight = "bold", color = P.text2 }) })
            else
                marker = ui.column({
                    width = 20, height = 20, radius = 6,
                    fill = selected and P.blue or P.fillSub,
                    align = "center", justify = "center",
                }, {
                    selected and ui.glyph({ name = "check", size = 12, color = P.onBlue }) or ui.box({ width = 0 }),
                })
            end
            rows[#rows + 1] = ui.column({
                key = "pkrow-" .. tostring(i),
                fill = selected and P.unreadBg or CLEAR,
                paddingH = 12, paddingV = 9,
                onClick = function()
                    if e.isDir then
                        pickerDir = e.path
                        pickerNotice = ""
                        render()
                    else
                        toggleFile(e)
                    end
                end,
            }, {
                ui.row({ gap = 10, align = "center" }, {
                    marker,
                    ui.column({ gap = 1, flexGrow = 1 }, {
                        ui.label({
                            text = common.truncate(e.name .. (e.isDir and "/" or ""), 26),
                            fontSize = 13, color = P.text,
                        }),
                    }),
                    e.isDir and ui.label({ text = "目录", fontSize = 10, color = P.text3 })
                        or ui.label({ text = common.formatSize(e.size), fontSize = 10, color = P.text3 }),
                }),
            })
            if i < #pickerEntries then
                rows[#rows + 1] = ui.separator({ spacing = 0, color = P.separator })
            end
        end
    end

    local footer
    if pickerNotice ~= "" then
        footer = ui.row({ gap = 6, align = "center", paddingH = 2, paddingT = 6 }, {
            ui.box({ width = 6, height = 6, radius = 3, fill = P.orange }),
            ui.label({ text = common.truncate(pickerNotice, 42), fontSize = 11, color = P.orange }),
        })
    else
        footer = ui.row({ gap = 6, align = "center", paddingH = 2, paddingT = 6 }, {
            ui.label({
                text = (pendingCount > 0 and ("已添加 " .. pendingCount .. " 个附件，") or "")
                    .. "点文件夹进入，点文件多选，再点右上角添加",
                fontSize = 10, color = P.text3,
            }),
        })
    end

    return {
        nav,
        #shortcutChips > 0 and ui.row({ gap = 6, align = "center", paddingB = 8 }, shortcutChips) or ui.box({ height = 0 }),
        ui.column({ fill = P.card, radius = 16, clip = true }, {
            pathRow,
            ui.separator({ spacing = 0, color = P.separator }),
        }),
        scrollViewport({
            ui.column({ fill = P.card, radius = 16, clip = true, paddingV = 2 }, rows),
        }, 240, "attach-pick-" .. tostring(pickerDir) .. "-" .. tostring(#pickerEntries)),
        footer,
    }
end

local function noticeKey()
    local msg = view.lastNotice or ""
    if msg == "" then return "" end
    return tostring(tonumber(view.noticeSeq) or 0) .. "|" .. msg
end

-- ---------------- 渲染入口（含入场动效） ----------------

render = function()
    if not isOpen then return end
    -- 只在筛选/账号真的变化时清空选中。不能每次 render 都按当前列表裁剪：
    -- 同步事件会在全选与删除之间刷新列表，导致大部分选中项被清掉，
    -- 表现为“全选删除只删了 3 个”。
    if selectMode then
        local fk = tostring(view.filter or "all") .. "|" .. tostring(view.accountFilter or "all")
        if selectFilterKey ~= "" and selectFilterKey ~= fk then
            selectedKeys = {}
            selectFilterKey = fk
        end
    end
    local children
    local v = view.view or "list"
    if v == "detail" then
        children = detailView()
    elseif v == "reply" then
        children = replyView()
    elseif v == "compose" then
        children = composeView()
    elseif v == "attachPick" then
        children = attachPickView()
    elseif v == "accounts" then
        children = accountsView()
    elseif v == "accountEdit" then
        children = accountEditView()
    else
        children = listView()
    end
    -- 首次见到该通知（或在关闭期间产生了新通知）则显示；已显示过的通知重开弹窗后隐藏。
    local nkey = noticeKey()
    if nkey == "" then
        noticeShowing = false
    elseif nkey ~= seenNoticeKey then
        seenNoticeKey = nkey
        noticeShowing = true
    end
    if noticeShowing then
        children[#children + 1] = ui.row({ gap = 6, align = "center", paddingT = 8 }, {
            ui.glyph({ name = "info-circle", size = 12, color = P.text3 }),
            ui.label({ text = common.truncate(view.lastNotice, 44), fontSize = 11, color = P.text3 }),
        })
    end

    -- 视图入场：缩放 0.97→1 + 淡入 0.55→1（easeOutCubic，220ms）
    local t = (now() - viewStart) / 220
    local scaleF, opacityF = 1, 1
    if t < 1 then
        local e = common.easeOutCubic(common.clamp(t, 0, 1))
        scaleF = 0.97 + 0.03 * e
        opacityF = 0.55 + 0.45 * e
    end

    panel.render(ui.column({
        padding = 16, gap = 6, radius = 22,
        fill = P.glass,
        scale = scaleF, opacity = opacityF,
    }, children))
end

noctalia.state.watch(STATE_KEY, function(value)
    view = value or common.defaultView()
    -- 发送成功/返回列表后清空本地待发送附件，下一次新建/回复从空白开始。
    if (view.view or "list") == "list" then
        composeAttachments = {}
        replyAttachments = {}
    end
    local vk = tostring(view.view or "list") .. "#" .. tostring(view.selectedUid or 0)
    if vk ~= lastViewKey then
        lastViewKey = vk
        viewStart = now()
        -- 进入邮件详情（或直接从一封切到另一封）时换新 key，正文从顶部开始。
        if (view.view or "list") == "detail" then
            detailScrollSeq = detailScrollSeq + 1
        end
    end
    -- 删除完成（或失败回退）后收起旋转图层。
    -- 必须在 viewStart 更新之后再判断：否则会用旧 viewStart 误关帧循环，
    -- 导致返回列表的入场动画卡在 0.55 透明度，整块面板看起来是灰的。
    if deletePending and ((view.view or "list") ~= "detail"
        or tonumber(view.selectedUid or 0) ~= deletePendingUid) then
        deletePending = false
        if (now() - viewStart) >= 260 then panel.setNeedsFrameTick(false) end
    end
    render()
end)

function onOpen(_context)
    isOpen = true
    P = common.palette()
    local v = noctalia.state.get(STATE_KEY)
    if v then view = v end
    -- 打开弹窗默认展开"所有"：清掉上次残留的筛选和详情选中态，
    -- 让面板每次都落在完整邮件列表（与"所有"统计标签一致）。
    view.filter = "all"
    view.accountFilter = "all"
    view.view = "list"
    view.selectedUid = 0
    selectMode = false
    selectedKeys = {}
    composeAttachments = {}
    replyAttachments = {}
    pickerSelected = {}
    pickerNotice = ""
    -- 重新打开弹窗：上次会话已显示过的通知条不再显示（除非此间产生了新通知）。
    noticeShowing = false
    lastViewKey = tostring(view.view or "list") .. "#" .. tostring(view.selectedUid or 0)
    viewStart = now()
    panel.setNeedsFrameTick(true)
    -- 打开弹窗即自动刷新：sync 命令会重新检测新邮件并重发 mail_list，
    -- 比单纯 list（仅按缓存序号重取）更能拿到最新邮件。
    sendAction("sync")
    -- 同步 service 侧筛选/视图，避免后续 mail_list 事件用旧筛选覆盖。
    sendAction("set_filter", { filter = "all" })
    sendAction("set_account", { account = "all" })
    render()
end

function onClose()
    isOpen = false
    panel.setNeedsFrameTick(false)
end

function onFrameTick(deltaMs)
    -- 只有入场动画和详情删除的旋转图层需要重绘（~30fps）；其余状态由 watch 驱动，
    -- 避免高频重建整棵树导致点击落到已销毁节点。
    local animating = (now() - viewStart) < 260
    if deletePending and now() - deleteStartAt > 10000 then
        deletePending = false
        if not animating then panel.setNeedsFrameTick(false) end
    end
    if not animating and not deletePending then return end
    local dt = tonumber(deltaMs) or 16
    tickAcc = tickAcc + dt
    if tickAcc >= 32 then
        tickAcc = 0
        pulse = pulse + dt / 1000.0 * 2
        if deletePending then
            deleteSpin = (deleteSpin + dt * 0.6) % 360  -- 约 600ms 一圈
        end
        render()
    end
end

render()
