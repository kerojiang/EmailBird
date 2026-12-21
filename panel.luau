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
local hoverUid = 0
local pulse = 0
local tickAcc = 0
local lastViewKey = ""
local viewStart = 0
local render
local filteredMails   -- 前向声明：header() 在选择模式下需要取当前可见列表

-- 多选删除：panel 本地选中态（key = "account:uid"），不写 service 状态。
local selectMode = false
local selectedKeys = {}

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
    return s == "idle" or s == "idle_renewed" or s == "connected" or s == "synced"
end

local function now()
    if noctalia.nowMs then return noctalia.nowMs() end
    return os.time() * 1000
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
                height = 30, primary = true, glyph = "trash",
                tooltip = "删除选中的邮件",
                onClick = function()
                    local sels = {}
                    local archiveField = nil
                    if view.filter == "sent" then archiveField = "sentMails"
                    elseif view.filter == "deleted" then archiveField = "deletedMails" end
                    for _, m in ipairs(filteredMails()) do
                        if selectedKeys[tostring(m.account or "") .. ":" .. tostring(m.uid)] then
                            sels[#sels + 1] = {
                                uid = tonumber(m.uid) or 0,
                                account = m.account or "",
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
                key = "selmode", hover = headerHover, glyph = "list-check",
                glyphSize = 15, tooltip = "进入多选模式",
                onClick = function() selectMode = true; selectedKeys = {}; render() end,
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

    -- macOS 质感：标题区与状态区用细分隔线分组，去掉外描边框。
    return ui.column({ gap = 12, paddingB = 14 }, {
        ui.row({ gap = 8, align = "center" }, {
            ui.column({ gap = 2 }, {
                ui.label({ text = "邮件", fontSize = 26, fontWeight = "bold", color = P.text }),
                ui.label({ text = "EmailBird", fontSize = 11, color = P.text3 }),
            }),
            ui.spacer({ flexGrow = 1 }),
            actions,
        }),
        ui.separator({ spacing = 0, color = P.separator }),
        statusLine,
        accountLine(),
        statsLine(),
    })
end

-- ---------------- 邮件列表（iOS 分组列表） ----------------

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
                sendAction("read", { uid = uid, account = account, archive = mail.archive and true or false })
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
        -- 账号胶囊：蓝色小标签，标明这封邮件来自哪个邮箱。
        ui.row({ gap = 5, align = "center" }, {
            ui.box({ width = 5, height = 5, radius = 3, fill = P.blue }),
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
local function scrollViewport(rows, height)
    return ui.column({
        height = height, clip = true,
        padding = 0, paddingH = 0, paddingV = 0,
    }, {
        ui.scroll({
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
        }, viewportH)
    end
    return children
end

-- ---------------- 详情视图 ----------------

local detailHover = {}
local function detailView()
    local uid = tonumber(view.selectedUid) or 0
    local selAccount = view.selectedAccount or ""
    local subject, from, date, mailAccount, mailAlias, mailEmail = "", "", "", selAccount, "", ""
    local localBody = ""
    -- 详情可能在任意筛选下打开：先把三个列表合并查找，归档条目（sent/deleted）
    -- 用它自带的 body 直接显示，不走 daemon 的 mail_body 事件。
    local sources = {}
    for _, m in ipairs(view.deletedMails or {}) do sources[#sources + 1] = m end
    for _, m in ipairs(view.sentMails or {}) do sources[#sources + 1] = m end
    for _, m in ipairs(view.mails or {}) do sources[#sources + 1] = m end
    for _, m in ipairs(sources) do
        local matchUid = tonumber(m.uid) == uid
        local matchAccount = (selAccount == "") or (m.account == selAccount)
        if matchUid and matchAccount then
            subject = m.subject or ""
            from = m.from or ""
            date = m.date and common.formatDate(m.date, true) or ""
            mailAccount = m.account or selAccount
            mailAlias = m.alias or ""
            mailEmail = m.email or ""
            if m.archive then localBody = m.body or "" end
            break
        end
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
                replyKeySeq = replyKeySeq + 1
                sendAction("set_view", { view = "reply" })
            end,
            onHover = function(h) detailHover.reply = h and true or false end,
        }),
        iconButton({
            key = "del", hover = detailHover, glyph = "trash", glyphSize = 16,
            tooltip = "删除邮件",
            onClick = function() sendAction("delete", { uid = uid, account = mailAccount }) end,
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

    return {
        nav, meta,
        scrollViewport({
            ui.column({ fill = P.card, radius = 16, padding = 14, gap = 12 }, {
                ui.label({
                    text = (localBody ~= "" and localBody) or
                           (view.body ~= "" and view.body or "（正在加载正文…）"),
                    fontSize = 14, color = P.text,
                }),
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
            }),
        }, 300),  -- 正文固定视口 300u：长正文可滚动，短正文也不塌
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
                sendAction("reply", { to = replyTo, subject = replySubject, body = replyBody, account = replyAccount })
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

local function noticeKey()
    local msg = view.lastNotice or ""
    if msg == "" then return "" end
    return tostring(tonumber(view.noticeSeq) or 0) .. "|" .. msg
end

-- ---------------- 渲染入口（含入场动效） ----------------

render = function()
    if not isOpen then return end
    -- 切换筛选/账号或邮件被删后，清掉已不在当前可见列表中的选中项，避免误删。
    if selectMode then
        local visible = {}
        for _, m in ipairs(filteredMails()) do
            visible[tostring(m.account or "") .. ":" .. tostring(m.uid)] = true
        end
        for k in pairs(selectedKeys) do
            if not visible[k] then selectedKeys[k] = nil end
        end
    end
    local children
    local v = view.view or "list"
    if v == "detail" then
        children = detailView()
    elseif v == "reply" then
        children = replyView()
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
    local vk = tostring(view.view or "list") .. "#" .. tostring(view.selectedUid or 0)
    if vk ~= lastViewKey then
        lastViewKey = vk
        viewStart = now()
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
    -- 只在入场动画期重绘（~30fps，260ms）；静止后完全不重建 UI 树。
    -- 依据本机 airRadio/panel.luau:686-687「列表页只在状态变化时由 watch
    -- 触发 render，避免列表被高频重建」、autoLycris/panel.luau:62-64
    --「每次 render 都要重建整棵树」。此前 connected 状态每 100ms render 一次，
    -- 鼠标按下→抬起之间整棵树被替换，点击落到已销毁节点导致「点了没反应」。
    -- 列表/详情/状态的内容刷新全部由 state watch 驱动，无需帧循环参与。
    local animating = (now() - viewStart) < 260
    if not animating then return end
    local dt = tonumber(deltaMs) or 16
    tickAcc = tickAcc + dt
    if tickAcc >= 32 then
        tickAcc = 0
        pulse = pulse + dt / 1000.0 * 2
        render()
    end
end

render()
