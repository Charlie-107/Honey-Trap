# NetScope Inventory

NetScope is a local network inventory dashboard. It discovers online devices with
`nmap`, records names, IPv4 addresses, MAC addresses and manufacturers, and
separates likely IoT devices from other assets. A bounded service scan identifies
open services and available product or version details.

The assessment planner builds an authorized, device-specific checklist for IT,
network, and IoT assets. Plans can be exported as JSON for evidence tracking.

The inventory interface adapts to desktop, tablet, and phone widths. It includes
device and service filters, sortable columns, copyable network addresses, and
CSV or JSON export of the currently filtered inventory.

## Quick start

Download the project from GitHub, start it, and the dashboard opens in your
browser by itself:

```bash
git clone https://github.com/spideyanik/network-inventory.git
cd network-inventory
./run
```

`./run` prints the NetScope banner, starts the server on the first free port
from `8080` upwards, waits until the dashboard answers, and then opens it in
your default browser. Press `Ctrl+C` in the terminal to stop it.

Useful options:

```bash
./run --port 9090     # pin the port
./run --no-browser    # just start the server and print the URL
./run --help
```

The launcher needs `python3` (3.10 or newer) and `nmap`. On Debian or Ubuntu:

```bash
sudo apt install python3 nmap
```

## Run

If you prefer the plain server without the banner or automatic browser window:

```bash
cd network-inventory
./run.sh
```

Open <http://127.0.0.1:8080> and select a directly connected network.

The interface is split into independent pages that share the same server state:

- Inventory: <http://127.0.0.1:8080/inventory>
- Assessments: <http://127.0.0.1:8080/assessments>
- Activity: <http://127.0.0.1:8080/activity>

To use a different port:

```bash
./run.sh --port 9090
```

For an authenticated deployment, create the private environment file first:

```bash
cp .netscope-env.example .netscope-env
chmod 600 .netscope-env
./run-public.sh
```

Never commit `.netscope-env`, tunnel credentials, or Cloudflare certificates.

The service binds to `127.0.0.1` by default. Do not expose it to another network
without adding authentication and HTTPS.

## Requirements

- Linux with the `ip` command
- Python 3.10 or newer
- `nmap`

No Python or JavaScript packages are required.

## Current Scope

- Host discovery checks the 50 most common TCP ports with light service detection.
- It does not test vulnerabilities, credentials, or internal device processes.
- Targets must be inside a directly connected IPv4 network.
- A single scan is limited to 4,096 addresses.
- Service detection is limited to the first 128 online devices per scan.
- MAC addresses are generally visible only on the same layer-2 network.
- Device type is a best-effort classification from hostname and manufacturer.
- Inventory is kept in memory and resets when the service restarts.
- Assessment plans are non-destructive and do not launch exploits, password
  attacks, denial-of-service tests, or persistence actions.

Only scan networks you own or are authorized to administer.

## Global Agent Mode

The public controller lets separate users inventory their own local networks
without exposing the controller host's LAN. Each user creates an isolated
capability workspace and pairs an outbound-only desktop agent.

Scan results remain saved in the workspace when the agent disconnects. From the
Inventory page, add devices manually or create a read-only share link for the
current inventory. Anyone with that link can view device names, addresses, and
scan details; revoke the link from the workspace to disable access.

Start the controller:

```bash
./run-controller.sh
```

Pair an agent using the short-lived code shown by the controller:

```bash
python3 agent.py --server https://your-controller.example --pair ABCD1234
python3 agent.py
```

The agent accepts only directly connected RFC1918 IPv4 networks with no more
than 4,096 addresses. It rejects arbitrary CIDRs and public internet targets.
