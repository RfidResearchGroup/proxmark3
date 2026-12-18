--[[
    Skylanders figures, read from resources/parsers/skylanders.json (shared with `hf mf view`).
    Find() takes type and sub type as stored in block 1, little endian hex.
--]]
local utils = require('utils')

local _names = nil

local function names()
    if _names == nil then
        local err
        _names, err = utils.ReadResourceJson('parsers/skylanders')
        if _names == nil then
            print('[!] skylanders.json: '..tostring(err))
            _names = {}
        end
    end
    return _names
end

-- json ids are big endian
local function swap16(h)
    return h:sub(3, 4)..h:sub(1, 2)
end

-- decimal, hexadecimal, ccc, elements, group, name
local function row(v)
    local id = swap16(v.id):lower()
    return {tostring(tonumber(v.id, 16)), id, swap16(v.variant):lower(), v.element or '', v.group or '', v.name}
end

local function find( main, sub)
    main = swap16(main:upper())
    sub = swap16(sub:upper())
    for _, v in ipairs(names()) do
        if v.variant ~= nil and v.id:upper() == main and v.variant:upper() == sub then
            return row(v)
        end
    end
    return nil
end
local function list()
    print ("Type\tSub\tElement\tGame            Name")
    print (string.rep('=', 54))
    for _, e in ipairs(names()) do
        if e.variant ~= nil then
            local v = row(e)
            print(("%s\t%s\t%s\t%-9s\t%s"):format(v[2],v[3],v[4], v[5], v[6] ))
        end
    end
end

return {
    Find = find,
    List = list,
}

--[[
    Variants seen but not in the json, sub type unknown.
    Prism Break (0700) and Eruptor (0900) are lightcore.
--{"0", "0000", "0030", "air", "regular", "Elite Whirlwind"},
--{"0", "0000", "0030", "air", "regular", "Polar Whirlwind"},
--{"4", "0400", "0030", "earth", "regular", "Birthday Bash"},
--{"5", "0500", "0030", "earth", "regular", "Elite Terrafin"},
--{"9", "0900", "0030", "fire", "regular", "Elite Eruptor"},
--{"9", "0900", "0030", "fire", "regular", "Volcanic Eruptor"},
--{"11", "0b00", "0030", "fire", "regular", "Cupid Flameslinger"},
--{"14", "0e00", "0030", "water", "regular", "Elite Gill Grunt"},
--{"14", "0e00", "0030", "water", "regular", "Tidal Wave Gill Grunt"},
--{"15", "0f00", "0030", "water", "regular", "Surfer Slam Bam"},
--{"18", "1200", "0030", "magic", "regular", "Royal Double Trouble"},
--{"19", "1300", "0030", "tech", "regular", "Elite Trigger Happy"},
--{"19", "1300", "0030", "tech", "regular", "Springtime Trigger Happy"},
--{"22", "1600", "0030", "tech", "regular", "Lucky Boomer"},
--{"23", "1700", "0030", "magic", "regular", "Buddy Wrecking Ball"},
--{"26", "1a00", "0030", "life", "regular", "Elite Stealth Elf"},
--{"26", "1a00", "0528", "life", "regular", "Dark Stealth Elf"},
--{"27", "1b00", "0030", "life", "regular", "Autumn Stump Smash"},
--{"28", "1c00", "0030", "magic", "regular", "Elite Spyro"},
--{"29", "1d00", "0030", "undead", "regular", "Hallows' Eve Hex"},
--{"30", "1e00", "0030", "undead", "regular", "Elite Chop Chop"},
--{"30", "1e00", "0030", "undead", "regular", "Grill Master Chop Chop"},
--{"32", "2000", "0030", "undead", "regular", "Skeletal Cynder"},
--{"100", "6400", "0030", "air", "giant", "Full blast Jet Vac"},
--{"103", "6700", "0030", "earth", "giant", "Jade Flashwing"},
--{"105", "6900", "0030", "fire", "giant", "Molten Hot Dog"},
--{"107", "6b00", "0030", "water", "giant", "Admiral Thumpback"},
--{"108", "6c00", "0030", "magic", "giant", "Hoppity Pop Fizz"},
--{"108", "6c00", "0030", "magic", "giant", "Punch Pop Fizz"},
--{"108", "6c00", "0030", "magic", "giant", "Fizzy Frenzy Pop Fizz"},
--{"112", "7000", "0030", "life", "giant", "Gnarly Tree Rex"},
--{"113", "7100", "0030", "life", "giant", "Sure shot Shroomboom"},
-- legendary Sorcerous Skull?
-- legendary flood flask?
--{"220", "dc00", "3130", "kaos", "trap", "Ultimate Kaos trap!"}, ?
--{"", "", "0030", "magic", "legendary", "Deja Vu"},
--{"", "", "0030", "tech", "legendary", "bouncer"},
--{"", "", "0030", "tech", "legendary", "jawbreaker"},
--{"", "", "0030", "undead", "legendary", "grim creeper"},
--{"", "", "0030", "undead", "legendary", "night shift"},
--{"", "", "0030", "air", "legendary", "blades"},
--{"", "", "0030", "air", "legendary", "jet vac"},
--{"", "", "0030", "air", "legendary", "Free Ranger"},
--{"", "", "0030", "life", "legendary", "stealth elf"},
--{"", "", "0030", "life", "legendary", "Bushwhack"},
--{"", "", "0030", "fire", "legendary", "ignitor"},
--{"", "", "0030", "water", "legendary", "slam bam"},
--{"", "", "0030", "water", "legendary", "chill"},
--{"", "", "0030", "", "legendary", "zoo lou"},
--{"450", "c201", "0234", "air", "trapmaster", "Special Gusto"},
--{"451", "c301", "0234", "air", "trapmaster", "Special Thunderbolt"},
--{"454", "c601", "0234", "earth", "trapmaster", "Special Wallop"},
--{"457", "c901", "0030", "earth", "regular", "Rocky Egg Roll"},
--{"459", "cb01", "0234", "fire", "trapmaster", "Special Ka Boom"},
--{"462", "6c00", "023c", "water", "trapmaster", "Instant Snap Shot"},
--, "water", "trapmaster", "Merry Snap Shot"},
--{"466", "d201", "0234", "magic", "trapmaster", "Special Blastermind"},
--{"467", "d301", "0234", "magic", "trapmaster", "Special Enigma"},
--{"469", "d501", "0030", "magic", "regular", "Charming Cobra Cadabra"},
--{"469", "d501", "0030", "magic", "regular", "King Cobra Cadabra"},
--{"470", "d601", "0234", "tech", "trapmaster", "Special Jawbreaker"},
--{"470", "d601", "0234", "tech", "trapmaster", "Knockout Jawbreaker"},
--{"471", "d701", "0234", "tech", "trapmaster", "Special Gearshift"},
--{"474", "da01", "0234", "life", "trapmaster", "Special Bushwhack"},
--{"475", "db01", "0234", "life", "trapmaster", "Special Tuff Luck"},
--{"476", "dc01", "0030", "life", "regular", "Dark Food Fight"},
--{"476", "dc01", "0030", "life", "regular", "Frosted Food Fight"},
--{"476", "dc01", "0030", "life", "regular", "Instant Food Fight"},
--{"479", "df01", "0234", "undead", "trapmaster", "Special Short Cut"},
--{"481", "e101", "0030", "undead", "regular", "Fortune Funny Bone"},
--{"482", "e201", "0234", "light", "trapmaster", "Special Knight light"},
--{"483", "e301", "0234", "light", "regular", "Special Spotlight"},
--{"484", "e401", "0234", "dark", "trapmaster", "Special Knight Mare"},
--{"485", "e501", "0234", "dark", "regular", "Special Blackout"},
-- MINI's
--{"508", "fc01", "0030", "air", "mini", "Power Punch Pet Vac"},
--{"507", "fb01", "0030", "fire", "mini", "Eggsellent Weeruptor"},
--{"540", "1c02", "0030", "life", "mini", "Gnarly Barkley"},
--{"3001", "b90b", "0030", "air", "SWAPFORCE", "Buttered Pop Thorn"},
--{"3002", "ba0b", "0030", "earth", "SWAPFORCE", "Dark Slobber Tooth"},
--{"3002", "ba0b", "0030", "earth", "SWAPFORCE", "Sundae Slobber Tooth"},
--{"3004", "bc0b", "0138", "fire", "SWAPFORCE", "Flip flop Fryno"},
--{"3006", "be0b", "0030", "life", "SWAPFORCE", "Jolly Bumble Blast"},
--{"3009", "c10b", "0030", "magic", "SWAPFORCE", "Enchanted Star Strike"},
--{"3009", "c10b", "0030", "magic", "SWAPFORCE", "Mystic Star Strike"},
--{"3010", "c20b", "0030", "tech", "SWAPFORCE", "Kickoff Countdown"},
--{"3010", "c20b", "0030", "tech", "SWAPFORCE", "New Year's Countdown"},
--{"3012", "c40b", "0030", "undead", "SWAPFORCE", "Snowler Roller Brawl"},
-- superchargers, from @rmaisonneuve, thanks!
--All 16 Swap Force Characters
--{"", "", "0030", "water", "SWAPFORCE", "Hoot Loop"},
--{"", "", "0030", "water", "SWAPFORCE", "Trap Shadow"},
--{"", "", "0030", "water", "SWAPFORCE", "Wash Buckler"},
--{"", "", "0030", "water", "SWAPFORCE", "Freeze Blade"},
--{"", "", "0030", "fire", "SWAPFORCE", "Magna Charge"},
--{"", "", "0030", "fire", "SWAPFORCE", "Spy Rise"},
--{"", "", "0030", "fire", "SWAPFORCE", "Doom Stone"},
--{"", "", "0030", "fire", "SWAPFORCE", "Rubble Rouser"},
--{"", "", "0030", "fire", "SWAPFORCE", "Blast Zone"}
--{"", "", "0030", "fire", "SWAPFORCE", "Fire Kraken"},
--{"", "", "0030", "fire", "SWAPFORCE", "Rattle Shake"},
--{"", "", "0030", "fire", "SWAPFORCE", "Night Shift"},
--{"", "", "0030", "life", "SWAPFORCE", "Stink Bomb"},
--{"", "", "0030", "life", "SWAPFORCE", "Grilla Drilla"},
--{"", "", "0030", "air", "SWAPFORCE", "Free Ranger"},
--{"", "", "0030", "air", "SWAPFORCE", "Boom Jet"},
-- from Flipper skylanders.nfc, variants from Dolphin Skylander.cpp
-- variant unknown
--{"235", "eb00", "", "", "item", "Imaginite Mystery Chest"},
--{"601", "5902", "", "", "", "King Pen"},
--{"613", "6502", "", "", "", "Golden Queen"},
--{"685", "ad02", "", "", "", "Fire Acorn"},
--]]
