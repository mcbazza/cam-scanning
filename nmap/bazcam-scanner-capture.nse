description = [[
A minimal version of bazcam-scanner.nse that simply captures an image.

It first tries to pull a still JPEG straight over HTTP (the /tmpfs/auto.jpg
snapshot endpoint these cheap cameras expose), which needs no external tools.
If no HTTP snapshot is available it falls back to the bazcam-scanner-capture.py
helper, which uses OpenCV to grab a frame from the RTSP stream.

It accepts these Nmap script arguments:
scriptdir = the directory where Nmap can find the `bazcam-scanner-capture.py` script (fallback only).
images    = the directory where the captured images are to be saved to.
httpport  = the HTTP port to try the snapshot on (default 80).

NB: if you run Nmap as `sudo`, I recommend that you give full paths.

Script : bazcam-scanner-capture.nse
Author : Bazza
Contact: twitter.com/mcbazza
Credits: My fellow PwnDefend Discordians
]]

---
-- @usage
-- nmap -Pn -p554 --script ./bazcam-scanner-capture.nse --script-args 'scriptdir=/home/bazza/bazcam-scanner,images=/home/bazza/bazcam-scanner/pt-images/' -iL pt-cams.txt
--
-- @output
-- PORT   STATE SERVICE REASON
-- 554/tcp  open     rtsp
-- | bazcam-scanner-capture:
-- |_  Saved HTTP snapshot: /home/bazza/bazcam-scanner/pt-images/192.168.1.150.jpg (/tmpfs/auto.jpg)
--
-- @args bazcam-scanner-capture.images directory to save captured images to
-- @args bazcam-scanner-capture.scriptdir directory holding the Python fallback helper + its env/ virtualenv
-- @args bazcam-scanner-capture.httpport HTTP port to try the snapshot on (default 80)
---

author = "mcbazza <twitter.com/mcbazza>"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"safe"}

local http = require "http"
local rtsp = require "rtsp"
local shortport = require "shortport"
local stdnse = require "stdnse"
local stringaux = require "stringaux"

portrule = shortport.port_or_service(554, "rtsp", "tcp", "open")

-- Common HTTP snapshot endpoints on these white-label IP cameras, best first.
local SNAPSHOT_URIS = {
  "/tmpfs/auto.jpg",
  "/tmpfs/snap.jpg",
  "/snapshot.jpg",
}

-- Wrap a value in single quotes so the shell treats it as one literal argument.
local function shell_quote(s)
  return "'" .. tostring(s):gsub("'", "'\\''") .. "'"
end

-- Write JPEG bytes to <imagedir>/<ip>.jpg. Returns the path on success, nil otherwise.
local function save_image(imagedir, ip, body)
  local sep = imagedir:match("/$") and "" or "/"
  local filename = imagedir .. sep .. ip .. ".jpg"
  local f, err = io.open(filename, "wb")
  if not f then
    stdnse.debug1("Could not open %s for writing: %s", filename, tostring(err))
    return nil
  end
  f:write(body)
  f:close()
  return filename
end

-- Primary method: pull a still JPEG over HTTP, no external tools needed.
-- Returns "<path> (<uri>)" on success, nil if no snapshot endpoint responds.
local function http_snapshot(host, httpport, imagedir)
  for _, uri in ipairs(SNAPSHOT_URIS) do
    local r = http.get(host, httpport, uri)
    -- A JPEG starts with the FF D8 SOI marker; guard against HTML error pages
    -- that some firmwares return with a 200.
    if r and r.status == 200 and r.body and r.body:sub(1, 2) == "\255\216" then
      local path = save_image(imagedir, host.ip, r.body)
      if path then
        return ("%s (%s)"):format(path, uri)
      end
    else
      stdnse.debug2("No snapshot at %s (status %s)", uri, r and tostring(r.status) or "nil")
    end
  end
  return nil
end

-- Fallback method: hand the RTSP stream to the OpenCV-based Python helper.
local function rtsp_capture(host, scriptdir, imagedir)
  -- Call the virtualenv's interpreter directly (by absolute path) rather than
  -- `cd`-ing and `source`-ing activate: activate only puts env/bin on PATH,
  -- so env/bin/python3 resolves the same modules with no shell dance.
  local py = scriptdir .. "/env/bin/python3"
  local script = scriptdir .. "/bazcam-scanner-capture.py"
  local cmd = ("%s %s -i %s -d %s 2>&1"):format(
    shell_quote(py), shell_quote(script), shell_quote(host.ip), shell_quote(imagedir))

  -- io.popen lets us capture the helper's output (saved path / errors), unlike
  -- os.execute which discards it.
  local pipe = io.popen(cmd, "r")
  local out = pipe and pipe:read("*a") or ""
  if pipe then pipe:close() end
  stdnse.debug1("capture helper output: %s", out)
  return out
end

-- The Action Section --
action = function(host, port)
  -- Accept both the namespaced form and the bare form used in the README/@usage.
  local path = stdnse.get_script_args({'bazcam-scanner-capture.path', 'path'}) or '*'
  local scriptdir = stdnse.get_script_args({'bazcam-scanner-capture.scriptdir', 'scriptdir'}) or '.'
  local imagedir = stdnse.get_script_args({'bazcam-scanner-capture.images', 'images'}) or 'cams/'
  local httpport = tonumber(stdnse.get_script_args({'bazcam-scanner-capture.httpport', 'httpport'})) or 80

  local helper = rtsp.Helper:new(host, port)
  local status = helper:connect()
  if ( not(status) ) then
    stdnse.debug2("ERROR: Failed to connect to RTSP server")
    return
  end

  local response
  status, response = helper:options(path)
  helper:close()
  if ( not(status) ) then
    return
  end

  local output = stdnse.output_table()
  local server = response.headers['Server']
  if server then
    output.server = server
  end

  -- Primary: HTTP snapshot. Fall back to the RTSP/OpenCV helper only if needed.
  local snapshot = http_snapshot(host, httpport, imagedir)
  if snapshot then
    output["Saved HTTP snapshot"] = snapshot
  else
    stdnse.debug1("No HTTP snapshot; falling back to RTSP/OpenCV helper")
    output["RTSP capture helper"] = rtsp_capture(host, scriptdir, imagedir)
  end

  return output
end
