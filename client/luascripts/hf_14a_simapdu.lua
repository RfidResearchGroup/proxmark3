local cmds = require('commands')
local getopt = require('getopt')
local ansicolors = require('ansicolors')

copyright = ''
author = 'Iceman'
version = 'v1.0.0'
desc = [[
Simulates an ISO/IEC 14443-4 type A tag whose APDUs are answered by this script.
The device forwards each I-block's APDU, the script sends the answer back.
This example answers SELECT with 9000 and anything else with 6D00, put your own
logic in `answer()`. An answer longer than the reader's frame goes in chained
blocks, up to 2048 bytes.
Press <Enter> or the pm3 button to stop.
]]
example = [[
    script run hf_14a_simapdu
    script run hf_14a_simapdu -u 11223344556677
    script run hf_14a_simapdu -t 11 -u 11223344
]]
usage = [[
script run hf_14a_simapdu [-h] [-t <type>] [-u <hex>]
]]
arguments = [[
    -h             this help
    -t <type>      hf 14a sim tag type that answers RATS, not 1 or 2 (default 4, ISO/IEC 14443-4)
    -u <hex>       4, 7 or 10 byte UID (default 11223344)
]]

-- hf 14a sim flags, see include/pm3_cmd.h
local FLAG_SIM_APDU = 0x2000
local FLAG_UID_IN_DATA = { [4] = 0x0010, [7] = 0x0020, [10] = 0x0030 }

-- answer bytes per packet, fits every device
local PART = 512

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

-- APDU in, answer out, both hex strings
local function answer(apdu)
    if apdu:sub(1, 4) == '00A4' then
        return '9000'
    end
    return '6D00'
end

-- a long answer goes in parts, CMD_HF_ISO14443A_SIM_APDU carries the last
local function send_answer(ans)
    while #ans > PART * 2 do
        core.SendCommandNG(cmds.CMD_HF_ISO14443A_SIM_APDU_PART, ans:sub(1, PART * 2))
        ans = ans:sub(PART * 2 + 1)
    end
    core.SendCommandNG(cmds.CMD_HF_ISO14443A_SIM_APDU, ans)
end

local function main(args)

    local tagtype = 4
    local uid = '11223344'
    for o, a in getopt.getopt(args, 'ht:u:') do
        if o == 'h' then return help() end
        if o == 't' then tagtype = tonumber(a) end
        if o == 'u' then uid = a end
    end

    if tagtype == nil or tagtype < 1 or tagtype > 15 then
        print('tag type must be 1..15')
        return
    end

    local uidflag = FLAG_UID_IN_DATA[#uid // 2]
    if #uid % 2 ~= 0 or uidflag == nil or uid:match('^%x+$') == nil then
        print('UID must be 4, 7 or 10 hex bytes')
        return
    end

    -- the CMD_HF_ISO14443A_SIMULATE payload: tagtype, flags (LE), uid[10], exitAfter,
    -- rats[20], ulauth_1a1_len, ulauth_1a2_len, ulauth_1a1[16], ulauth_1a2[16], ulauth_1a2_mirror
    local flags = FLAG_SIM_APDU + uidflag
    local payload = string.format('%02X%02X%02X', tagtype, flags % 256, flags // 256)
                    ..uid..string.rep('00', 10 - #uid // 2)
                    ..string.rep('00', 1 + 20 + 2 + 32 + 1)

    print('Press <Enter> or the pm3 button to stop')
    core.SendCommandNG(cmds.CMD_HF_ISO14443A_SIMULATE, payload)

    while true do

        if core.kbd_enter_pressed() then
            core.SendCommandNG(cmds.CMD_BREAK_LOOP, '')
            core.WaitForResponseTimeout(cmds.CMD_HF_MIFARE_SIMULATE, 1000)
            break
        end

        local resp = core.WaitForResponseTimeout(cmds.CMD_UNKNOWN, 100)
        if resp then
            local count, cmd, length, magic, status = bin.unpack('SSIc', resp)
            if cmd == cmds.CMD_HF_MIFARE_SIMULATE then
                print(string.format('Simulation ended, status %d', status))
                break
            end

            if cmd == cmds.CMD_HF_ISO14443A_SIM_APDU then
                local _, apdu = bin.unpack('H'..length, resp, 13)
                local ans = answer(apdu:upper())
                print('>> '..apdu..'   << '..ans)
                send_answer(ans)
            end
        end
    end
end

main(args)
