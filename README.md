# 🐍 Python for Hackers

> **Practical Python for security professionals** — pentesters, bug hunters, CTF players, and analysts who want to write real tools, not just learn syntax.

No fluff. No "build a to-do app." Just Python skills that translate directly to security work.

---

## 📖 What's in Here

This repo is a structured reference, not a passive read. Open a topic, run the examples in your terminal, and understand the output. Everything is written assuming you already know how computers and networks work.

**Python version:** Python 3.10+ (always)

---

## 📚 Contents

### 🔰 Basics ([`Python_Basics.md`](./Python_Basics.md))

| # | Topic | What You'll Learn |
|---|-------|-------------------|
| 1 | **Setup & Environment** | Virtual envs, running scripts, security packages |
| 2 | **How Python Works** | Execution model, indentation, philosophy |
| 3 | **Variables & Data Types** | `int`, `str`, `bytes`, `bool`, `None` |
| 4 | **Strings** | The most important data type in security work |
| 5 | **Numbers & Math** | Bitwise ops, hex/binary, port arithmetic |
| 6 | **Booleans & Comparisons** | Truthy/falsy values, logical operators |
| 7 | **Input & Output** | `print()`, `input()`, `sys.argv` |
| 8 | **Lists** | Wordlists, port lists, comprehensions |
| 9 | **Dictionaries** | Scan results, structured data storage |
| 10 | **Tuples & Sets** | Credential pairs, deduplication |
| 11 | **Control Flow** | Decision making, `match/case` |
| 12 | **Loops** | Iterating targets, `break`/`continue` patterns |
| 13 | **Functions** | Writing reusable scanner components |
| 14 | **File Operations** | Wordlists, scan output, JSON results |
| 15 | **Error Handling** | Network failures, timeouts, graceful exits |
| 16 | **Modules & Imports** | `socket`, `subprocess`, `hashlib`, `re`, `base64` |
| 17 | **Built-in Functions** | The essentials — no import needed |
| 18 | **Quick Reference Card** | Everything on one page |

---

## 🔧 Security-Relevant Examples Throughout

Rather than hello-world filler, examples are grounded in real security context:

- Port scanning with `socket`
- Loading and iterating wordlists
- Hashing passwords with `hashlib`
- Base64 encoding/decoding for auth headers and payloads
- Running tools via `subprocess` safely
- Parsing IP addresses and HTTP responses with `re`
- Storing scan results as nested dicts and JSON
- Handling network timeouts and connection errors
- Building CLI tools with `sys.argv`
- Bytes vs strings — why it matters for network work

---

## 🚀 Getting Started

```bash
# Clone the repo
git clone https://github.com/0xFuffM3/python-for-hackers.git
cd python-for-hackers

# Set up a virtual environment
python3 -m venv env
source env/bin/activate

# Install commonly used security packages
pip install requests paramiko scapy pwntools python-nmap cryptography
```

Then open [`Python_Basics.md`](./Python_Basics.md) and start from wherever makes sense for your level.

---

## 🗺️ Roadmap

- [x] **Basics** — core language features with security context
- [ ] **Advanced** — classes & OOP, decorators, generators, threading
- [ ] **Networking** — raw sockets, packet crafting with Scapy
- [ ] **Web** — `requests`, session handling, fuzzing, scraping
- [ ] **Exploitation** — `pwntools`, binary exploitation scripting
- [ ] **Active Directory** — `impacket`, LDAP, Kerberos
- [ ] **CTF Toolkit** — crypto, encoding, reverse engineering helpers

---

## ⚠️ Disclaimer

This material is for **educational purposes and authorized security testing only.**  
Use these techniques on systems you own or have explicit written permission to test.  
Unauthorized access to systems is illegal.

---

## 🤝 Contributing

Contributions welcome — especially:
- Real-world script examples
- Corrections or improvements to existing content
- New topics in the roadmap above

Open an issue or submit a PR.

---

*Python for Hackers — because your tools should be as sharp as your skills.*
