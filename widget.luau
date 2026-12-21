--!nonstrict
-- EmailBird 栏挂件（Apple 质感）：信封图标 + 未读徽章 + 状态点。
-- 左键：开关面板；中键：强制同步（plugin.toml 已声明 middle = "none"）。
-- 状态来自 service 发布的 STATE_KEY，此处只渲染，不改业务状态。

local common = require("./lib/common.luau")

local STATE_KEY  = common.STATE_KEY
local ACTION_KEY = common.ACTION_KEY
local PANEL_ID   = common.PANEL_ID

local view = noctalia.state.get(STATE_KEY) or common.defaultView()
local P = common.palette()

local function sendAction(action)
    noctalia.state.set(ACTION_KEY, { action = action })
end

local function render()
    P = common.palette()
    local unread = tonumber(view.unread) or 0
    local status = view.status or "off"
    local connected = (status == "idle" or status == "idle_renewed"
        or status == "connected" or status == "synced" or status == "pop3_mode")
    local dotColor = connected and P.green or P.text3

    -- 默认仅在有未读邮件时显示；开启 show_when_idle 后始终显示（参照 printers 插件）。
    local showIdle = noctalia.getConfig("show_when_idle") == true
    barWidget.setVisible(showIdle or unread > 0)

    local stateText = view.statusText ~= "" and view.statusText or "未连接"
    local subtitle = stateText
    if unread > 0 then
        subtitle = subtitle .. " · " .. unread .. " 封未读"
    end
    barWidget.setTooltip({
        { key = "EmailBird", value = subtitle },
    })

    -- 未读徽章：iOS 红底圆角徽章 + 细描边（与系统栏形成分层）。
    -- 尺寸 15×15（原 17×17 偏大），translateX/Y 按中心不变换算：
    -- 原中心 x = 18 - 8 + 8.5 = 18.5，现 18 - 7 + 7.5 = 18.5；
    -- 原中心 y = -7 + 8.5 = 1.5，现 -6 + 7.5 = 1.5。
    local badge
    if unread > 0 then
        local label = unread > 99 and "99+" or tostring(unread)
        badge = ui.column({
            width = 15, height = 15, radius = 8,
            fill = P.red,
            border = P.glass, borderWidth = 1,
            align = "center", justify = "center",
            translateX = -7, translateY = -6,
        }, {
            ui.label({ text = label, fontSize = 8, fontWeight = "bold", color = P.onBlue }),
        })
    end

    -- 状态点：连接时绿色，否则灰色。
    -- badge (column, 宽 15) 会占据 row 的布局宽度并把后面的节点右推；无未读时
    -- 占位 box 宽 0 不推。为让绿点始终固定在信封右下角，有徽章时把这段多出的
    -- 15px 布局宽度用 translateX 抵消掉。基础偏移 -1 让绿点比角标略微靠右，
    -- 与角标拉开一点距离；有/无徽章用同一基准，避免角标出现时绿点跳动。
    local badgeWidth = unread > 0 and 15 or 0
    local statusDot = ui.box({
        width = 5, height = 5, radius = 3,
        fill = dotColor,
        translateX = -1 - badgeWidth, translateY = 6,
    })

    -- 为什么显式 width=28：官方文档声明 translateX/translateY "paint only，
    -- never change layout"，徽章(15px)与绿点(5px)虽被 translateX 画到图标角上，
    -- 但仍各占一份布局宽度；容器显式 width>0 时 desired.width 锁定为该值，
    -- 超宽子节点按自身尺寸排列、不压缩，绘制位置由 translateX 决定。
    -- 精确算绘制右缘：徽章布局于 x=18 + translateX(-7) + 宽15 = 26；
    -- 绿点 x=33 + translateX(-16) + 宽5 = 22。取 28 可完整容纳两者、
    -- 角标不被相邻插件遮挡，同时把占位从 40 压到 28，视觉位置一点不变。
    -- iconRow 始终是 ui.row，width 恒为主轴；方向差异只在外层 container 处理。
    local iconRow = ui.row({
        width = 28, gap = 0, align = "center", clip = false,
    }, {
        ui.glyph({ name = "mail", size = 18, color = P.text }),
        -- ui.row 子节点必须是 table；无未读时用零宽 box 占位，避免
        -- "ui tree node is not a table" 警告（journalctl 反复出现）。
        badge or ui.box({ width = 0, height = 0 }),
        statusDot,
    })

    local container = barWidget.isVertical() and ui.column or ui.row
    barWidget.render(container({ gap = 0, align = "center", clip = false }, { iconRow }))
end

noctalia.state.watch(STATE_KEY, function(value)
    view = value or common.defaultView()
    render()
end)

function onClick()
    noctalia.togglePanel(PANEL_ID)
end

function onMiddleClick()
    sendAction("sync")
end

render()
