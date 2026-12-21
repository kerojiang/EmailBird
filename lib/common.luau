--!nonstrict
-- EmailBird 共享常量与工具，供 service / widget / panel 复用。

local M = {}

M.STATE_KEY  = "emailbird/view"
M.ACTION_KEY = "emailbird/action"
M.PANEL_ID   = "local/emailbird:panel"

-- ---------------------------------------------------------------------------
-- Apple 风格设计令牌（iOS/macOS 系统色 + 半透明材质层）
-- 依据：本机参考插件已使用 8 位 hex（#RRGGBBAA，如 #E8563F30 / #FFFFFF5E），
--       noctalia.isDarkMode() / getColor(role) 为 Runtime API 文档公开接口。
-- ---------------------------------------------------------------------------
function M.isDark()
    if noctalia.isDarkMode then return noctalia.isDarkMode() == true end
    return true
end

-- Apple 系统语义色（亮/暗双套）；固定 hex 以脱离 Noctalia 主题波动，保证一致的质感。
function M.palette()
    if M.isDark() then
        return {
            blue     = "#0A84FF",   -- iOS systemBlue（暗）
            green    = "#30D158",   -- systemGreen
            red      = "#FF453A",   -- systemRed
            orange   = "#FF9F0A",   -- systemOrange
            purple   = "#BF5AF2",
            text     = "#F5F5F7",   -- label
            text2    = "#98989F",   -- secondaryLabel
            text3    = "#6E6E73",   -- tertiaryLabel
            -- 材质层（半透明叠加，模拟毛玻璃/分层）
            glass    = "#1C1C1EEB",  -- 面板底：近黑 + 94% 不透明
            card     = "#2C2C2ECC",  -- 分组卡片：systemGray6 叠加
            cardHi   = "#3A3A3CD9",  -- hover/按下
            separator= "#54545866",  -- 分隔线
            fillSub  = "#3A3A3A99",  -- 次级胶囊按钮
            shadow   = "#0000004D",  -- 投影
            onBlue   = "#FFFFFF",
            unreadBg = "#0A84FF26",  -- 未读邮件行底色（蓝色薄底，一眼区分新邮件）
        }
    end
    return {
        blue     = "#007AFF",   -- iOS systemBlue（亮）
        green    = "#34C759",
        red      = "#FF3B30",
        orange   = "#FF9500",
        purple   = "#AF52DE",
        text     = "#1C1C1E",
        text2    = "#6E6E73",
        text3    = "#8E8E93",
        glass    = "#F2F2F7F2",  -- systemGroupedBackground
        card     = "#FFFFFFED",  -- 分组卡片：近白
        cardHi   = "#E9E9EEE8",
        separator= "#C6C6C880",
        fillSub  = "#E5E5EAE6",
        shadow   = "#0000001F",
        onBlue   = "#FFFFFF",
        unreadBg = "#007AFF14",  -- 未读邮件行底色（亮色薄蓝底）
    }
end

-- easeOutCubic：苹果 UI 常用的减速曲线（参考本机 memeSearch/panel.luau 的同款实现）。
function M.easeOutCubic(t)
    local u = 1 - (t or 0)
    return 1 - u * u * u
end

-- 数值夹取
function M.clamp(v, lo, hi)
    if v < lo then return lo end
    if v > hi then return hi end
    return v
end

-- 初始视图状态（所有入口通过 noctalia.state 共享这些 plain values）。
function M.defaultView()
    return {
        status = "off",          -- off / starting / idle / connected / error / pop3_mode
        statusText = "",
        unread = 0,
        baseline = 0,
        deletedCount = 0,        -- 已删除总数 = 服务器 Trash 基线 + 本地永久删除增量
        serverDeletedCountByAccount = {}, -- account_id -> 服务器 \Trash 数量（sync 时刷新）
        localDeletedCountByAccount = {},  -- account_id -> 本地永久删除数（EXPUNGE，不进 Trash）
        sentCount = 0,           -- 本次运行累计已发送（回复）数
        filter = "all",          -- 列表筛选：all / unread / sent / deleted
        accountFilter = "all",   -- 账号筛选："all" 或账号 id，切换只看某个邮箱
        accountAliases = {},     -- account_id -> alias（账号切换胶囊显示用）
        readKeys = {},           -- "account:token" -> true（IMAP uid / POP3 UIDL，已持久化）
        deletedMails = {},       -- 已删除归档（含 uid/subject/from/date/account；POP3 持久化）
        sentMails = {},          -- 已发送归档（含回复与新建邮件；POP3 持久化）
        accountUnread = {},      -- account_id -> 未读数
        baselineByAccount = {},  -- account_id -> EXISTS 基线
        mails = {},              -- 数组：{ uid, subject, from, account, alias }
        selectedUid = 0,
        selectedAccount = nil,   -- 当前打开邮件所属账号
        body = "",
        bodyAccount = nil,       -- 当前正文所属账号
        bodyLoaded = false,      -- 当前邮件正文已收到（区分「空正文」与「加载中」）
        images = {},             -- 当前正文的图片 {path, url}，本地文件路径供 ui.image 显示
        attachments = {},        -- 当前邮件附件 [{index, name, size, mime, savedPath?}]
        attachmentAccount = nil, -- 当前附件所属账号
        attachmentUid = 0,       -- 当前附件所属邮件 uid
        attachmentBusy = nil,    -- 正在保存/打开的附件 index（nil=空闲）
        view = "list",           -- list / detail / reply / compose / attachPick / accounts / accountEdit
        accountsConfig = {},     -- 账号管理：脱敏后的账号列表（id/alias/email/protocol/preset/hosts/ports/passwordSet）
        accountsReady = false,   -- service 已发布过 accountsConfig（真源已加载）
        accountEditId = "",      -- 正在编辑的账号 id（空=新增）
        lastNotice = "",
        noticeSeq = 0,
        busy = false,
        configured = false,
    }
end

-- 浅拷贝（state 跨 entry 是拷贝语义，写入前先拷贝避免污染）。
function M.copy(t)
    if type(t) ~= "table" then return t end
    local o = {}
    for k, v in pairs(t) do o[k] = v end
    return o
end

-- 截断到 n 个字符，超出加省略号（面板里控制长主题）。
-- 按字符数截断（UTF-8 安全）：中文占 1 个字符但 3 字节，
-- 按字节 string.sub 会从 UTF-8 序列中间切断导致乱码。
function M.truncate(s, n)
    if not s then return "" end
    local bytes = #s
    if bytes <= n then return s end
    local chars, i = 0, 1
    while i <= bytes and chars < n do
        local c = string.byte(s, i)
        local step = 1
        if c >= 0xF0 then step = 4
        elseif c >= 0xE0 then step = 3
        elseif c >= 0xC0 then step = 2 end
        i = i + step
        chars = chars + 1
    end
    local cut = i - 1
    if cut > bytes then cut = bytes end
    return string.sub(s, 1, cut) .. "…"
end

-- 邮件 Date 头（RFC 2822，如 "Fri, 18 Dec 2026 10:30:00 +0800"）转中文显示。
-- daemon/maild.c:915-919、1159-1168 把 Date 头原文放进 mail.date；此前面板
-- 直接用 tostring + truncate，显示成英文缩写。full=true 带年份（详情页），
-- false 为短格式（列表）。解析失败时原样返回，避免显示空白。
local MONTH_NUM = {
    Jan = "1", Feb = "2", Mar = "3", Apr = "4", May = "5", Jun = "6",
    Jul = "7", Aug = "8", Sep = "9", Oct = "10", Nov = "11", Dec = "12",
}

function M.formatDate(s, full)
    if not s or s == "" then return "" end
    local v = tostring(s)
    local month, day, year, hh, mm

    -- RFC 2822: [Fri,] 18 Dec 2026 10:30:00 +0800
    local d, mo, y, h, mi = string.match(v, "(%d%d?)%s+(%a%a%a)%s+(%d%d%d%d)%s+(%d%d):(%d%d)")
    if d and MONTH_NUM[mo] then
        day, month, year, hh, mm = d, MONTH_NUM[mo], y, h, mi
    else
        -- ISO 风格兜底: 2026-12-18 10:30:00
        local y2, m2, d2, h2, mi2 = string.match(v, "(%d%d%d%d)%-(%d%d)%-(%d%d)[%sT](%d%d):(%d%d)")
        if y2 then
            year, month, day, hh, mm = y2, tostring(tonumber(m2)), d2, h2, mi2
        end
    end

    if not day or not month then return v end
    -- 去掉前导 0，中文里 "08月" 显得生硬。
    local cnDay = tostring(tonumber(day))
    local cnMon = tostring(tonumber(month))
    if full and year then
        return year .. "年" .. cnMon .. "月" .. cnDay .. "日 " .. hh .. ":" .. mm
    end
    return cnMon .. "月" .. cnDay .. "日 " .. hh .. ":" .. mm
end

-- 从 "From: Name <addr>" 里取显示名，取不到就用地址。
function M.senderName(from)
    if not from or from == "" then return "(未知)" end
    local name = string.match(from, "^\"?(.-)\"?%s*<")
    if name and name ~= "" then
        name = string.gsub(name, "^%s+", "")
        name = string.gsub(name, "%s+$", "")
        return name
    end
    local addr = string.match(from, "<([^>]+)>")
    if addr then return addr end
    return from
end

-- 附件大小显示：B / KB / MB（保留 1 位小数并去掉 .0）。
function M.formatSize(bytes)
    local n = tonumber(bytes) or 0
    if n < 1024 then return tostring(math.floor(n)) .. " B" end
    local units = { "KB", "MB", "GB" }
    local v = n
    local u = "B"
    for i = 1, #units do
        v = v / 1024
        u = units[i]
        if v < 1024 then break end
    end
    local s = string.format("%.1f", v)
    if string.sub(s, -2) == ".0" then s = string.sub(s, 1, -3) end
    return s .. " " .. u
end

-- UTF-8 按字符取前 n 个字符（不切断多字节序列）。
local function utf8Prefix(s, n)
    if n <= 0 then return "" end
    local chars, i, bytes = 0, 1, #s
    while i <= bytes and chars < n do
        local c = string.byte(s, i)
        local step = 1
        if c >= 0xF0 then step = 4
        elseif c >= 0xE0 then step = 3
        elseif c >= 0xC0 then step = 2 end
        i = i + step
        chars = chars + 1
    end
    local cut = i - 1
    if cut > bytes then cut = bytes end
    return string.sub(s, 1, cut)
end

-- 附件文件名净化：只保留 basename，去掉路径分隔/控制字符/各系统保留字符，
-- 防目录穿越与非法文件名；保留中文等 UTF-8 字符，超长时保扩展名截断。
function M.safeFilename(name, maxChars)
    local v = tostring(name or "")
    -- 取最后一个 / 或 \ 之后的部分（同时在 Windows/Unix 语义下防穿越）。
    v = string.gsub(v, "\\", "/")
    v = string.match(v, "([^/]*)$") or ""
    v = string.gsub(v, "[%z\1-\31\127]", "_")
    v = string.gsub(v, '[\\/:*?"<>|]', "_")
    v = string.gsub(v, "^%s*(.-)%s*$", "%1")
    v = string.gsub(v, "^%.+", "")   -- 隐藏文件 / . / .. 归一
    v = string.gsub(v, "^%s+", "")
    if v == "" then return "attachment" end
    local limit = tonumber(maxChars) or 80
    -- 按字符数截断（含中文时字节数不等于字符数）。
    local chars, i = 0, 1
    while i <= #v and chars < limit do
        local c = string.byte(v, i)
        local step = 1
        if c >= 0xF0 then step = 4
        elseif c >= 0xE0 then step = 3
        elseif c >= 0xC0 then step = 2 end
        i = i + step
        chars = chars + 1
    end
    if i <= #v then
        local cut = i - 1
        local stem, ext = string.match(v, "^(.*)(%.[%w]+)$")
        if stem and ext and #ext <= 12 and #stem > 0 then
            local keep = limit - #ext
            if keep < 1 then keep = 1 end
            v = utf8Prefix(stem, keep) .. ext
        else
            v = utf8Prefix(v, limit)
        end
    end
    if v == "" then return "attachment" end
    return v
end

return M
