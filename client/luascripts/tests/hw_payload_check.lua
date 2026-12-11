local getopt = require('getopt')
local ansicolors = require('ansicolors')
local cmds = require('commands')
local R = require('testresult')

copyright = ''
author = 'Proxmark3 contributors'
version = 'v1.0.0'
desc = [[
Sends malformed command payloads the firmware must reject, and checks that the
device answers each with PM3_EINVARG (or, where the firmware sends no reply,
stays silent) and still answers a ping.

Firmware without these checks corrupts its own memory on most of them and
usually stops answering: power cycle the device afterwards. Nothing is written
to flash or to a card. CMD_FLASHMEM_WRITE is left out because old firmware
would write to the SPI flash.

No tag needed.
]]
example = [[
    1. script run tests/hw_payload_check -y
]]
usage = [[
script run tests/hw_payload_check [-h] [-y]
]]
arguments = [[
    -h             : this help
    -y             : run, accepting that firmware without the checks may need a power cycle
]]

local PM3_SUCCESS = 0
local PM3_EINVARG = -2
local TIMEOUT = 2500

local ISO14B_CONNECT = 0x01
local ISO14B_DISCONNECT = 0x02
local ISO14B_RAW = 0x08
local ISO14B_APPEND_CRC = 0x20

local RULE = R.RULE

-- little endian hex of n in nbytes
local function le(n, nbytes)
    local s = ''
    for _ = 1, nbytes do
        s = s .. ('%02X'):format(n % 256)
        n = math.floor(n / 256)
    end
    return s
end

local function signed8(v)
    if v ~= nil and v > 127 then return v - 256 end
    return v
end

local function send(cmd, hex, timeout)
    local c = Command:newNG{cmd = cmd, data = hex}
    local resp, err = c:sendNG(false, timeout or TIMEOUT)
    if resp == nil then return nil, err end
    return signed8(resp.Status)
end

local function alive()
    local st = send(cmds.CMD_PING, '')
    return st == PM3_SUCCESS
end

local CASES = {
    {
        name = 'hf 14b raw, rawlen 0xFFFF with CRC',
        cmd = cmds.CMD_HF_ISO14443B_COMMAND,
        -- iso14b_raw_cmd_t: u16 flags, u32 timeout, u16 rawlen
        data = le(ISO14B_CONNECT + ISO14B_DISCONNECT + ISO14B_RAW + ISO14B_APPEND_CRC, 2) .. le(0, 4) .. le(0xFFFF, 2),
    },
    {
        name = 'lf hitag eload, len 0x2100 past emulator memory',
        cmd = cmds.CMD_LF_HITAG_ELOAD,
        -- lf_hitag_t: u8 type, u16 len
        data = le(2, 1) .. le(0x2100, 2) .. string.rep('00', 48),
    },
    {
        name = 'hf legic eset, len above the bytes sent',
        cmd = cmds.CMD_HF_LEGIC_ESET,
        noreply = true,
        -- legic_packet_t: u16 offset, u16 len, u8 iv
        data = le(0, 2) .. le(0x400, 2) .. le(0x55, 1) .. string.rep('00', 16),
    },
    {
        name = 'hf legic writer, len above the bytes sent',
        cmd = cmds.CMD_HF_LEGIC_WRITER,
        data = le(0x20, 2) .. le(0x400, 2) .. le(0x55, 1) .. string.rep('00', 16),
    },
    {
        name = 'hf epa replay, offset past the APDU buffer',
        cmd = cmds.CMD_HF_EPA_REPLAY,
        -- epa_replay_t: u8 apdu_num, u16 offset, u16 len
        data = le(1, 1) .. le(200, 2) .. le(4, 2) .. string.rep('AA', 4),
    },
    {
        name = 'hf epa replay, apdu_num 6 of 5',
        cmd = cmds.CMD_HF_EPA_REPLAY,
        data = le(6, 1) .. le(0, 2) .. le(4, 2) .. string.rep('AA', 4),
    },
    {
        name = 'lf simask, packet shorter than its header',
        cmd = cmds.CMD_LF_ASK_SIMULATE,
        -- lf_asksim_t is 4 bytes, the bit count wraps to 65534
        data = le(1, 1) .. le(0, 1),
    },
    {
        name = 'lf simfsk, fc 0',
        cmd = cmds.CMD_LF_FSK_SIMULATE,
        -- lf_fsksim_t: fchigh, fclow, separator, clock, bits
        data = le(0, 1) .. le(8, 1) .. le(0, 1) .. le(50, 1) .. string.rep('01', 8),
    },
    {
        name = 'lf simfsk, rf/65 shorter than fc/243',
        cmd = cmds.CMD_LF_FSK_SIMULATE,
        data = le(27, 1) .. le(243, 1) .. le(0, 1) .. le(65, 1) .. string.rep('000001', 57),
    },
}

---
-- Usage help
local function help()
    print(copyright)
    print(author)
    print(version)
    print(desc)
    print(ansicolors.cyan..'Usage'..ansicolors.reset)
    print(usage)
    print(ansicolors.cyan..'Arguments'..ansicolors.reset)
    print(arguments)
    print(ansicolors.cyan..'Example usage'..ansicolors.reset)
    print(example)
end

local function main(args)

    local confirmed = false
    for o, _ in getopt.getopt(args, 'hy') do
        if o == 'h' then return help() end
        if o == 'y' then confirmed = true end
    end

    if confirmed == false then
        help()
        print('[!] add -y to run')
        return
    end

    if alive() == false then
        print('[!] device does not answer a ping')
        return 1
    end

    local counter = R.counter()
    print(RULE)
    for _, c in ipairs(CASES) do
        local st, err = send(c.cmd, c.data)
        local ok
        if c.noreply then
            ok = (st == nil)
        else
            ok = (st == PM3_EINVARG)
        end
        local up = alive()
        local verdict = (ok and up) and R.OK or R.FAIL
        local got = (st ~= nil) and ('status ' .. st) or ('no reply ' .. tostring(err or ''))
        print(('%-52s %-26s %s'):format(c.name, got, verdict))
        counter:add(ok and up)
        if up == false then
            print('[!] device stopped answering, power cycle it')
            break
        end
    end
    print(RULE)
    return counter:summary()
end

main(args)
