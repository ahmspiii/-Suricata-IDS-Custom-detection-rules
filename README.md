# -Suricata-IDS-Custom-detection-rules
A hands-on network security project using Suricata IDS to detect real-time network attacks and suspicious traffic patterns on a live Linux environment.



> Built and tested on Ubuntu. All rules are written and validated against live traffic.

---

## 📌 What This Rules Detects

| # | Rule | SID | Description |
|---|------|-----|-------------|
| 1 | DoS Attack Detection | 200001 | High-volume TCP traffic flood to server |
| 2 | SSH Brute Force Detection | 200002 | Repeated SSH login attempts from same source |
| 3 | Port Scanning Detection | 200003 | SYN-flag sweeps across ports |
| 4 | Excessive DNS Requests | 200009 | Possible DNS tunneling / exfiltration |

---

## 📝 Rules

```
# DoS Attack Detection
alert tcp any any -> any any (msg:"Possible DoS attack"; flow:to_server; threshold:type both, track by_src, count 100, seconds 10; sid:200001; rev:1;)

# SSH Brute Force Detection
alert tcp any any -> any 22 (msg:"Possible SSH brute force"; flow:to_server; threshold:type both, track by_src, count 10, seconds 60; sid:200002; rev:1;)

# Port Scanning Detection
alert tcp any any -> any any (msg:"Port scan detected"; flags:S; threshold:type both, track by_src, count 20, seconds 10; sid:200003; rev:1;)

# Excessive DNS Requests (possible DNS tunneling)
alert udp any any -> any 53 (msg:"Excessive DNS requests"; threshold:type both, track by_src, count 50, seconds 30; sid:200009; rev:1;)

```

---

## 🧰 Environment

| Component | Details |
|-----------|---------|
| OS | Ubuntu |
| IDS Engine | Suricata |
| Interface | `eth0` (or your active NIC) |
| Config | `/etc/suricata/suricata.yaml` |
| Logs | `/var/log/suricata/fast.log` |

---

## ⚙️ Setup & Installation

### 1. Install Suricata

```bash
sudo apt install suricata -y
```

### 2. Find Your Network Interface

```bash
ip a
```

### 3. Configure Suricata

```bash
sudo mousepad /etc/suricata/suricata.yaml
```

Update `HOME_NET` to match your network range.

### 4. Update Suricata Rulesets

```bash
sudo suricata-update
```

### 5. Add Custom Rules

```bash
nano local.rules
```

Paste the rules above, then register the file in `suricata.yaml`:

```yaml
rule-files:
  - /path/to/local.rules
```

---

## ✅ Validate & Run

### Test Configuration

```bash
sudo suricata -T -c /etc/suricata/suricata.yaml -i eth0
```

### Start Capturing

```bash
sudo suricata -c /etc/suricata/suricata.yaml -i eth0
```

---

## 📊 Monitoring Alerts

```bash
tail -f /var/log/suricata/fast.log
```

Sample alert output:

```
[**] [1:200002:1] Possible SSH brute force [**]
[Classification: Potentially Bad Traffic] [Priority: 2]
01/01-12:00:00.000000  192.168.1.100:54321 -> 192.168.1.1:22
TCP TTL:64 TOS:0x0 ID:1337 IpLen:20 DgmLen:60 S
```

---

## 🗂️ Repository Structure

```
suricata-nids/
├── rules/
│   └── local.rules            # All custom detection rules
├── configs/
│   └── suricata.yaml.example  # Example Suricata configuration
├── screenshots/               # Alert screenshots
└── README.md
```
---

## 📚 References

- [Suricata Official Docs](https://docs.suricata.io/)
- [Suricata Rule Writing Guide](https://docs.suricata.io/en/latest/rules/intro.html)
- [Emerging Threats Rulesets](https://rules.emergingthreats.net/)

---

##  About

This project is a practical deep-dive into **network security monitoring** and **intrusion detection**. Everything here is hands-on — real rules, real traffic, real alerts.

---

> ⚠️ **Disclaimer:** This project is for educational and defensive security purposes only. Only test on networks you own or have explicit permission to monitor.
