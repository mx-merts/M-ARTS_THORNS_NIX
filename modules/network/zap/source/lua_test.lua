-- zap.lua with the real "circular" of zapret2 and without packets. learn.rs runs it in "cargo test":
--   luajit lua_test.lua <zapret2/lua> <zap.lua>
-- What nfqws2 and zapret-lib.lua give to the scripts is made here as far as it is needed.
function DLOG() end
DLOG_ERR, b_debug, VERDICT_PASS, TH_RST = error, false, 0, 4
bitand = require("bit").band
NOW = 1000
os.time = function() return NOW end
function orchestrate() end
function plan_instance_pop(d) return table.remove(d.plan, 1) end
function plan_instance_execute(d, v, i) SENT = tonumber(i.arg.strategy) return v end
function deepcopy(o) return o end
function dis_reverse() end
function rawsend_dissect() RESET = true end
function pos_get(d) return d.seq end
function is_retransmission(d) return d.again end
function host_ip() return "192.0.2.1" end
dofile(arg[1] .. "/zapret-auto.lua")
dofile(arg[2])

local N = 6 -- five strategies and "pass"
local ARG = {key = "learned", inseq = "100", fails = "2", reset = "", success_detector = "zap_opened", failure_detector = "zap_failed"}
local function packet(c, out, o)
    local d = {track = c, arg = ARG, plan = {}, outgoing = out, l7payload = o.hello and "tls_client_hello" or "unknown", seq = o.seq or 1, again = o.again, dis = {payload = o.data or "", tcp = {th_flags = o.flags or 16}}}
    for i = 1, N do d.plan[i] = {arg = {strategy = tostring(i)}} end
    SENT = nil
    zap_first(nil, d)
    circular(nil, d)
    return SENT
end
local function open(name) return {hostname = name, lua_state = {}, pos = {reverse = {tcp = {winsize = 1}}}} end
local function hello(c, again) return packet(c, true, {hello = true, data = "\22", again = again}) end
local function cut(c) packet(c, false, {flags = 4}) end
local function silence(c) for _ = 1, 3 do hello(c, true) end end
local function answer(c) packet(c, false, {data = "\22", seq = 3000}) end
local function goes_on(c) packet(c, true, {data = "\20", seq = 500}) end
local function works(c) answer(c) goes_on(c) end
local function fresh() autostate, ZAP_LAST, RESET = nil, nil, nil end
local function row(n, f) local t = {} for i = 1, n do t[i] = f(i) end return table.concat(t, " ") end
local function is(what, got, want) if tostring(got) ~= tostring(want) then error(what .. ": " .. tostring(got) .. ", not " .. want, 2) end end

for _, gap in ipairs {1, 59, 61, 300} do
    fresh()
    is("one failure each, tries " .. gap .. " s apart", row(7, function() local c = open("a") local s = hello(c) cut(c) NOW = NOW + gap return s end), "1 2 3 4 5 6 1")
    fresh()
    is("a blocker that cuts twice, " .. gap .. " s apart", row(7, function() local c = open("a") local s = hello(c) cut(c) cut(c) NOW = NOW + gap return s end), "1 2 3 4 5 6 1")
end

fresh()
local six = {}
for i = 1, 6 do six[i] = open("a") hello(six[i]) end
for i = 1, 6 do cut(six[i]) end
is("six connections at once are one failure", hello(open("a")), 2)
fresh()
for i = 1, 6 do six[i] = open("a") hello(six[i]) end
for i = 1, 6 do silence(six[i]) end
is("six silent ones too", hello(open("a")), 2)
is("and the program is told", RESET, true)

fresh()
for _ = 1, 3 do local c = open("a") hello(c) cut(c) end
local c = open("a") is("the fourth", hello(c), 4) works(c)
is("what has worked is where the next name begins", hello(open("b")), 4)
local d = open("a") hello(d) cut(d)
is("one that has opened stays after one failure", hello(open("a")), 4)
d = open("a") hello(d) cut(d)
is("and moves on after two", hello(open("a")), 5)

fresh()
local x, y = open("a"), open("a")
hello(x) hello(y) silence(x)
is("sent again with the next one", hello(y, true), 2) works(y)
is("and that is the one that has worked", ZAP_LAST, 2)

fresh()
for i = 1, 5 do c = open("a") hello(c) cut(c) end
c = open("a") is("pass", hello(c), 6) works(c)
is("that pass works says nothing about the blocker", ZAP_LAST, nil)

fresh()
c = open("near") hello(c) answer(c) packet(c, true, {data = "\21", seq = 500})
is("the server has answered a decoy and the program gives up: a failure", hello(open("near")), 2)
is("and nothing that has worked", ZAP_LAST, nil)
c = open("near") hello(c) packet(c, false, {data = "\21"})
is("an alert as the first word: a failure", hello(open("near")), 3)
c = open("near") hello(c) works(c) packet(c, true, {data = "\21", seq = 900})
is("an alert at the end of a good connection is none", hello(open("near")), 3)
print("OK")
