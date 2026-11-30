# cam-scanning
Place to store my various exposed IoT cam-scanning work and info

## Nmap scripts
All the scripts live in [`nmap/`](nmap/). Run them from the repo by path (as below), or copy them into Nmap's scripts directory and use the bare script name instead.

### bazcam-scanner
[bazcam-scanner.nse](nmap/bazcam-scanner.nse) - This is an Nmap script that will aid you in detecting and pulling down useful info from cheapo IP-Cams that are likely exposed via UPnP, where the cam interface is then also publicly exposed.
There's no brute-forcing. It checks whether the cam's admin i/f is exposed over HTTP on 80, 81 or 8080/tcp, and if so, will tell you if certain files are present. On 554/tcp it reports the RTSP `Server` header.

Use it like this:
```
nmap -p80,554 -sV --script ./nmap/bazcam-scanner.nse <target>
```
**NB:** Finding ports 80 and 554 open is an (almost) sure-fire way of finding that the cheapo IP-cam is exposed due to UPnP being '`on`' by default (both in the IP-cam settings, and at the broadband router). The script doesn't _need_ UPnP to be exposing stuff. It just means that more info from the cam is available, if it is.

### bazcam-scanner-capture
[bazcam-scanner-capture.nse](nmap/bazcam-scanner-capture.nse) - Captures a still image from each cam it finds. It tries an HTTP snapshot first, then falls back to a Python/OpenCV helper that grabs a frame from the RTSP stream. See [nmap/README.md](nmap/README.md) for setup and usage.

### rtsp-baz-url-brute
[rtsp-baz-url-brute.nse](nmap/rtsp-baz-url-brute.nse) - A modified copy of Nmap's stock `rtsp-url-brute`. It tries a list of common RTSP stream paths with `DESCRIBE` requests on 554, 8554 and 10554/tcp, and reports which ones exist. Unlike `bazcam-scanner`, this one **is** brute-forcing (categories `brute`, `intrusive`).
```
nmap -p554,8554,10554 --script ./nmap/rtsp-baz-url-brute.nse <target>
```
It uses Nmap's bundled `rtsp-urls.txt` by default; pass `--script-args rtsp-baz-url-brute.urlfile=<file>` to use your own list.

### Testing these scripts:

This Shodan query will find you lots of publicly exposed cams for you to test against.
https://www.shodan.io/search?query=has_screenshot%3Atrue+port%3A554+server%3A+hipcam

### Disclaimer:
Don't do crimes. If you get into trouble using this, it wasn't my fault. This was your warning. Also, UPnP was a mistake. You should turn it off, and go check your parents/etc. And stop using cheap shi#ty IP cams that are >10yrs old.

---

# More, coming soon...
