--[[
    Disney Infinity figures, read from resources/parsers/disney_infinity.json (shared with `hf mf view`).
    Find() takes the decimal model id.
--]]
local utils = require('utils')

local _names = nil

local function names()
    if _names == nil then
        local err
        _names, err = utils.ReadResourceJson('parsers/disney_infinity')
        if _names == nil then
            print('[!] disney_infinity.json: '..tostring(err))
            _names = {}
        end
    end
    return _names
end

-- decimal, di edition, model name
local function find( main )
    main = main:lower()
    for _, v in ipairs(names()) do
        if v.id:lower() == main then
            return {v.id, v.edition or '', v.name}
        end
    end
    return nil
end
local function list()
    print ("Type\tEdition\t Model name")
    print (string.rep('=', 54))
    for _, v in ipairs(names()) do
        print(("%s\t%s\t%s"):format(v.id, v.edition or '', v.name ))
    end
end

return {
    Find = find,
    List = list,
}
