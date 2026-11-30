# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this repo is

A collection of Nmap NSE (Lua) scripts, with a Python helper, for fingerprinting cheap generic IP cameras (e.g. "Hipcam" devices). These cameras are usually exposed publicly because UPnP is on in both the camera and the router. There is no build system or test suite. Everything lives in `nmap/`.

The branches carry different scripts:
- `main` has `bazcam-scanner.nse` and `rtsp-baz-url-brute.nse`.
- `capture-images` has `bazcam-scanner.nse` plus the image-capture pair, `bazcam-scanner-capture.nse` and `bazcam-scanner-capture.py`, along with `nmap/README.md` and `nmap/requirements.txt`. It does not have `rtsp-baz-url-brute.nse`.

## Running / checking scripts

Run scripts from the repo by path; they don't need installing into Nmap's scripts directory:

```
nmap -p80,554,1935 -sV --script ./nmap/bazcam-scanner.nse <target>
nmap -p554,8554,10554 --script ./nmap/rtsp-baz-url-brute.nse <target>          # main
nmap -Pn -p554 --script ./nmap/bazcam-scanner-capture.nse \
  --script-args 'scriptdir=/abs/path/to/helper,images=/abs/path/to/images/' <target>  # capture-images
```

- Load/parse check without scanning: `nmap --script-help ./nmap/<script>.nse`. A Lua compiler isn't installed.
- Debug output (`stdnse.debug1/2`): add `-d` or `-dd`.
- Bulk targets come from Shodan: `shodan download ...` then `shodan parse --fields ip_str ... > ips.txt`, then pass the file with `nmap -iL ips.txt`. See `nmap/README.md`.

## Script architecture

Each `.nse` file uses the standard NSE layout: `description`, an NSEDoc block (`@usage`/`@output`/`@args`), `author`/`license`/`categories`, `portrule`, then `action`. The READMEs copy the `@usage` lines, so update them when behaviour changes.

**`bazcam-scanner.nse`** (category `safe`). A single `action` that branches on port number:
- **554/tcp**: sends an RTSP `OPTIONS *` request using `rtsp.Helper` and returns the `Server` header.
- **80/81/8080**: makes a HEAD request, falling back to GET (or using GET when the `useget` arg is set). It then GETs each path in `FILE_URIS`, the `/log/*` files these cameras leave readable, and appends one line per file to `result.rawheader`. The output is therefore the HTTP headers followed by the file results. It also regex-parses `/log/syslog.txt` for a login username. To probe more files, add them to `FILE_URIS`.

**`bazcam-scanner-capture.nse` + `.py`** (`capture-images` branch). The NSE script confirms RTSP on 554 with an `OPTIONS` request, then shells out via `os.execute` to the Python helper, which uses OpenCV (`cv2.VideoCapture`) to grab one frame and save it as `<ip>-<port>.jpg`. Script args `scriptdir` (where the `.py` and its `env/` virtualenv live) and `images` (output dir) are passed through to the shell command; give absolute paths, especially under `sudo`. `requirements.txt` pins the Python deps.

**`rtsp-baz-url-brute.nse`** (`main`, categories `brute`, `intrusive`). A modified copy of Nmap's stock `rtsp-url-brute`; local changes are marked with `-- Baz` comments. It widens the `portrule` to 554/8554/10554, includes the port in reported URLs, reads Nmap's bundled `nselib/data/rtsp-urls.txt` (or the `urlfile` arg), and sends a DESCRIBE per URL across worker coroutines, grouping results into discovered (200) / other codes / errors.