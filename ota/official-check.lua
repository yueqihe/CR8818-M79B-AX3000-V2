local ok, result = pcall(function()
    return require("xiaoqiang.util.XQNetUtil").checkUpgrade()
end)
if not ok or type(result) ~= "table" then
    print("official_unavailable")
    return
end
local update = tonumber(result.needUpdate)
if update == 0 then
    print("official_current")
    return
end
local version = result.version
if update == 1 and type(version) == "string" and #version <= 20
    and version:match("^%d+%.%d+%.%d+$") then
    print("official_available " .. version)
else
    print("official_unavailable")
end
