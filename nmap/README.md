# Nmap scanning and capturing still images

Script: `bazcam-scanner.nse` \
This is the "scan-only" script.

Script: `bazcam-scanner-capture.nse` \
This is a cut-down version of the script (doesn't attempt to pull down any exposed info), and instead will attempt to capture a still image and save it to a folder.

It captures the image in one of two ways:
1. **HTTP snapshot (tried first).** It requests the snapshot endpoints these cams expose (`/tmpfs/auto.jpg`, `/tmpfs/snap.jpg`, `/snapshot.jpg`) and saves the first real JPEG it gets. This needs nothing besides Nmap. The image is saved as `<ip>.jpg`.
2. **RTSP frame grab (fallback).** If no HTTP snapshot is available, it runs the `bazcam-scanner-capture.py` helper, which uses OpenCV to grab a frame from the RTSP stream. This needs the Python setup below. The image is saved as `<ip>-<port>.jpg`.

If your targets serve HTTP snapshots you can skip the setup, but without it you'll get no image from cams that only expose RTSP.

### Script arguments
| Argument | Meaning |
|---|---|
| `images` | Directory to save captured images to (default `cams/`). |
| `scriptdir` | Directory holding `bazcam-scanner-capture.py` and its `env/` virtualenv. Only used by the RTSP fallback. |
| `httpport` | Port to try the HTTP snapshot on (default `80`). |

Each can also be given with the script-name prefix, e.g. `bazcam-scanner-capture.images=...`.

---

## Setting up Environment for script to capture images

Please note that the following was originally written for a fresh Ubuntu 22.04 LTS VM, and has also been tested on Kali (Python 3.14). \
A virtual Python environment is utilised to ensure that we can install the required modules, and so that any exernal updates will then not interfere with them.

### Installing the required Linux packages
```
sudo apt install nmap python3-pip python3-venv -y
```
### Create the environment
Copy the scripts and `requirements.txt` from this repo's `nmap/` folder into a working folder, and create the virtualenv there. It **must** be called `env` and sit in the same folder as `bazcam-scanner-capture.py`, because the Nmap script runs `<scriptdir>/env/bin/python3` directly.
```
mkdir bazcam-scanner
cp cam-scanning/nmap/bazcam-scanner-capture.nse cam-scanning/nmap/bazcam-scanner-capture.py cam-scanning/nmap/requirements.txt bazcam-scanner/
cd bazcam-scanner
python3 -m venv env
```

### Activate the virtual Python environment
You only need to activate it to install the modules. The Nmap script uses the virtualenv's Python directly, so it doesn't need to be active when you scan.
```
source env/bin/activate
```

### Install python modules (into the virtual Python environment)
```
pip3 install -r requirements.txt
```

### How to use the Nmap script in association with the Python script
For this example there is an Hipcam-based IP Camera on `192.168.1.150` where video is being exposed without authentication on `554/tcp`.

The required `bazcam-scanner-capture.py` file is saved to: `/home/bazza/bazcam-scanner`

The captured image is to be saved to: `/home/bazza/bazcam-scanner/` \
The captured image would be saved as `192.168.1.150.jpg` if it came from an HTTP snapshot, or `192.168.1.150-554.jpg` if it came from the RTSP fallback.

Run it from the `bazcam-scanner` folder:

**NB:** If you invoke Nmap via `sudo` you should send full paths to the Nmap script arguments
```
nmap -Pn -p554 --script ./bazcam-scanner-capture.nse --script-args 'scriptdir=/home/bazza/bazcam-scanner,images=/home/bazza/bazcam-scanner/' 192.168.1.150
```
If the cam's web interface is on a port other than 80, add it with `httpport`, e.g. `--script-args 'scriptdir=...,images=...,httpport=81'`.

---
## Using Shodan CLI in association with `bazcam-scanner-capture` scripts

This is a demo of how you can use the Shodan.io API / CLI, in order to get a list of IPs that you'd then like to capture images from.

**NB:** You're going to need a Shodan account, along with the CLI installed to your environment and configured with your API key.

### Search + download the results for all Hipcam cameras that Shodan has discovered in GB.
```
shodan download gb-cams "country:gb port:554 "200 OK" Server: Hipcam"
```

### Parse the downloaded search results and save the list of IPs to a file
```
shodan parse --fields ip_str gb-cams.json.gz >gb-cams.txt
```

### Using the list of IPs to scan against
```
nmap -Pn -p554 --script ./bazcam-scanner-capture.nse --script-args 'scriptdir=/home/bazza/bazcam-scanner,images=/home/bazza/bazcam-scanner/' -iL gb-cams.txt
```
---
## Disclaimer
Don't do crime. Disable UPnP. The 's' in IoT stands for 'Security'. If your devices are no longer supported, maybe you should replace them? Be curious. Hack the Planet.
