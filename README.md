# NetShield AI: Network Anomaly Detection & Threat Monitoring

NetShield AI is a web platform that captures network packets **live**, detects suspicious behaviour, names the type of attack, scores the risk, and explains each alert in plain language through an AI assistant.

## What it does

- **Live packet capture** from the network adapter using Scapy.
- **Rule-based detection** of SYN floods, port scans, traffic floods, large outbound transfers and probing of sensitive ports.
- **Machine-learning anomaly detection** with an Isolation Forest that learns the network's own normal behaviour.
- **Attack types** shown on every alert (Denial of Service, Reconnaissance, Possible data theft, Unauthorised access attempt).
- **Risk score (0-100)** based on recent unresolved alerts.
- **AI assistant** that explains why an alert happened, what type of threat it is and how to fix it.
- **Alert management**: severity levels, status tracking (Open, Investigating, Resolved), CSV report export.
- **Secure access**: sign in, sign up, three roles (admin, analyst, viewer), team management and an audit log.
- **Dataset training**: attack classifiers trained on CICIDS2017 and UNSW-NB15 with accuracy, precision, recall and F1-score reports.

## How it works

1. **Capture**: Scapy reads packets from the network card.
2. **Aggregate**: traffic is grouped per source address into 5-second windows.
3. **Detect**: rules and the Isolation Forest analyse every window.
4. **Store**: alerts, users and the audit log are kept in SQLite.
5. **Serve**: FastAPI provides the data and enforces permissions.
6. **Display**: the dashboard refreshes every 3 seconds.
7. **Explain**: a local language model (Ollama) answers questions using the stored alert evidence.

## Detection rules

| Alert | Trigger (per 5-second window) | Severity | Attack type |
|---|---|---|---|
| SYN flood | 100+ connection requests, over 80% of the source's packets, fewer than 10 targets | Critical | Denial of Service |
| Port scan | 20+ ports probed on one host | High | Reconnaissance |
| Traffic flood | 3,000+ packets per second from an outside source | High | Denial of Service |
| Large outbound transfer | 50+ MB sent | Medium | Possible data theft |
| Sensitive port probing | 10+ requests involving ports 23, 445 or 3389 | Medium | Unauthorised access attempt |
| Behaviour anomaly | Isolation Forest finds the traffic unusual | Low | Unclassified |

Repeated alerts of the same type from the same source are suppressed for 60 seconds.

## Technology

- Backend: Python, FastAPI, Scapy, scikit-learn, XGBoost, pandas
- Frontend: HTML, CSS, JavaScript (no build step)
- Database: SQLite
- Security: PBKDF2 password hashing, JWT tokens, role-based access control
- AI assistant: Ollama with Llama 3.2 (runs locally)
- Deployment: Docker on an AWS EC2 server

## Project structure

```
app.py            Backend: capture, detection, API, AI assistant
index.html        Dashboard (login, sign up, all pages, chatbot)
train.py          Trains classifiers on CICIDS2017 and UNSW-NB15
attack_test.py    Sends safe test packets to trigger real alerts
requirements.txt  Python libraries
Dockerfile        Container build
reports/          Training results (metrics.json and per-attack reports)
datasets/         NOT included: download separately (see below)
```

## Run it locally (Windows)

1. Install Python and [Npcap](https://npcap.com) (needed for packet capture).
2. Open PowerShell **as Administrator** in the project folder and run:

```
python -m pip install -r requirements.txt
$env:ADMIN_PASSWORD = "ChooseAStrongPassword"
python -m uvicorn app:app --port 8000
```

3. Open http://127.0.0.1:8000 and sign in as `admin@netshield.local`.

Optional AI assistant: install [Ollama](https://ollama.com/download) and run `ollama pull llama3.2`. Without it, the assistant gives basic rule-based explanations.

Useful settings (environment variables): `ADMIN_PASSWORD`, `JWT_SECRET`, `IFACE` (network adapter), `ALLOW_SIGNUP=0` (disable public sign-up), `OLLAMA_MODEL`.

## Datasets and training

The datasets are large and are not stored in this repository. Download them and place the CSV files in:

- `datasets/CICIDS2017/`
- `datasets/UNSW-NB15/Training and Testing Sets/` (the files ending in `-set.csv`)

Then run `python train.py`. It trains one XGBoost classifier per dataset on an 80/20 split and writes the models to `models/` and the metrics to `reports/metrics.json`.

## Testing the detection

Run `python attack_test.py` from an Administrator PowerShell while the server is running. It sends a small port scan, a sensitive-port probe and a SYN burst to a reserved example address. Real packets are captured and alerts appear within seconds. The **Run Test Attacks** button creates simulated alerts marked "(test)" for the flood and data-transfer types. Only test on networks you own.

## Deployment

The project runs in Docker with host networking and packet-capture permissions:

```
docker build -t netshield .
docker run -d --name netshield --restart unless-stopped --network host \
  --cap-add NET_RAW --cap-add NET_ADMIN \
  -e JWT_SECRET=<random-string> -e ADMIN_PASSWORD=<password> -e ALLOW_SIGNUP=0 \
  -v $PWD/netshield.db:/app/netshield.db netshield
```

Access the dashboard through an SSH tunnel so it is not exposed to the internet. A cloud server only sees its own traffic.

## Limitations

- The dataset-trained classifiers are not yet connected to live traffic, because the datasets describe whole connections while the live system measures per-source windows.
- Only IPv4 traffic is analysed.
- Behaviour anomalies can be harmless (streaming, updates), so false alarms occur.
- The traffic-flood and large-transfer alerts were demonstrated with simulated data only.
- The AI assistant can make mistakes: check its answers against the alert evidence.
- Threat-intelligence feeds, geographic mapping, notifications and SIEM integration are not implemented.

## Responsible use

Capture and test only on networks you own or have permission to monitor.
