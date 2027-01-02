-- Three small helpers around "circular" of zapret2, for the names that ZAP has learned (learn.rs).
-- "circular" keeps one number for each name: which strategy it is at. Left alone
--   every new name would begin with the first one, although all of them meet the same blocker.
--     So whatever has opened something last is where the next new name begins;
--   a browser with six connections at once would count six failures of one strategy, and jump
--     over the next ones untried. So only a connection that began with the strategy that is on
--     now counts;
--   every strategy would get its two chances (fails=2). That is right for one that has worked and
--     now and then has a bad moment, and too slow for a name that has never opened: there one
--     failure is enough, however long ago the last one was;
--   an answer of the server would be a success. But a decoy that was meant to die on the way
--     reaches a server that stands near (one of a CDN at the provider), the server answers the
--     decoy, and the program ends that with an alert. So it has opened when the server has
--     answered and the program goes on.
-- lua_test.lua tries all of that with the real "circular".

local ALERT = 21 -- the first byte of an alert of TLS

-- Before "circular", with the same key.
function zap_first(ctx, desync)
    local host = automate_host_record(desync)
    if not host then return end
    if not host.nstrategy then host.nstrategy = ZAP_LAST or 1 end
    if not host.zap_opened then
        host.failure_counter = 1
        host.failure_time_last = os.time()
    end
    local conn = automate_conn_record(desync)
    if conn and desync.outgoing and desync.l7payload == "tls_client_hello" then
        -- What it began with, and what it was sent with last: another connection may have moved
        -- the number in between.
        if not conn.zap_began then conn.zap_began = host.nstrategy end
        conn.zap_sent = host.nstrategy
    end
end

-- An alert where the handshake should be: the first word of the server, or what the program says
-- to the answer of the server.
local function alert(desync, conn)
    local data = desync.dis.payload
    if not data or #data == 0 or data:byte(1) ~= ALERT then return false end
    if desync.outgoing then return conn.zap_answered end
    return pos_get(desync, 's') == 1
end

-- failure_detector of "circular".
function zap_failed(desync, conn)
    if not alert(desync, conn) and not standard_failure_detector(desync, conn) then return false end
    local host = automate_host_record(desync)
    return not host or not conn.zap_began or conn.zap_began == host.nstrategy
end

-- success_detector of "circular".
function zap_opened(desync, conn)
    if not desync.outgoing then
        if standard_success_detector(desync, conn) then conn.zap_answered = true end
        return false
    end
    local data = desync.dis.payload
    if not conn.zap_answered or not data or #data == 0 or alert(desync, conn) then return false end
    local host = automate_host_record(desync)
    if host then
        host.zap_opened = true
        -- The last strategy is "pass", it changes nothing: that it works says something about
        -- this name and nothing about the blocker.
        if host.ctstrategy and conn.zap_sent and conn.zap_sent < host.ctstrategy then ZAP_LAST = conn.zap_sent end
    end
    return true
end
