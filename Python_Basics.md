# Python Basics — Security Professional Edition
### For Pentesters · Bug Hunters · Security Analysts · CTF Players

> **Who this is for:** You don't need to be a developer. These notes assume you know how computers work, understand networking, and want to use Python as a weapon — not build websites.  
> **How to use:** Read the concept, run the examples in your terminal, understand the output. Don't just read — type it out.  
> **Python version:** Python 3.10+ (always use Python 3, never Python 2)

---

## TABLE OF CONTENTS

1. [Setup & Environment](#1-setup--environment)
2. [How Python Works](#2-how-python-works)
3. [Variables & Data Types](#3-variables--data-types)
4. [Strings — The Most Important Data Type in Security](#4-strings--the-most-important-data-type-in-security)
5. [Numbers & Math](#5-numbers--math)
6. [Booleans & Comparisons](#6-booleans--comparisons)
7. [Getting Input & Showing Output](#7-getting-input--showing-output)
8. [Lists — Ordered Collections](#8-lists--ordered-collections)
9. [Dictionaries — Key-Value Storage](#9-dictionaries--key-value-storage)
10. [Tuples & Sets](#10-tuples--sets)
11. [Control Flow — Making Decisions](#11-control-flow--making-decisions)
12. [Loops — Doing Things Repeatedly](#12-loops--doing-things-repeatedly)
13. [Functions — Reusable Blocks of Code](#13-functions--reusable-blocks-of-code)
14. [File Operations — Read & Write](#14-file-operations--read--write)
15. [Error Handling — When Things Break](#15-error-handling--when-things-break)
16. [Modules & Imports — Using Existing Code](#16-modules--imports--using-existing-code)
17. [Essential Built-in Functions](#17-essential-built-in-functions)
18. [Quick Reference Card](#18-quick-reference-card)

---

## 1. SETUP & ENVIRONMENT

### Check What You Have
```bash
# Check if Python is installed
python3 --version       # Should show 3.10+
pip3 --version          # Python package manager

# On Kali Linux — Python 3 is pre-installed
# On Windows — download from python.org
```

### Virtual Environments (Always Use These)
> **What is this?** A virtual environment is an isolated box for your Python project. It keeps packages separate between projects so they don't conflict.

```bash
# Create a virtual environment for a project
python3 -m venv myproject

# Activate it
source myproject/bin/activate        # Linux/Mac
myproject\Scripts\activate           # Windows

# Install packages inside it
pip install requests

# Leave the environment
deactivate
```

### Running Python Code
```bash
# Method 1: Run a .py file
python3 script.py

# Method 2: Interactive mode (type and run line by line)
python3
>>> print("hello")
hello
>>> exit()

# Method 3: One-liner from terminal (useful in security!)
python3 -c "print('hello from terminal')"
python3 -c "import socket; print(socket.gethostbyname('google.com'))"
```

### Installing Security-Relevant Packages
```bash
pip install requests          # HTTP requests
pip install paramiko          # SSH
pip install scapy             # Packet crafting
pip install pwntools          # Exploit dev / CTF
pip install python-nmap       # Nmap wrapper
pip install cryptography      # Encryption
pip install impacket          # Windows/AD attacks
```

---

## 2. HOW PYTHON WORKS

### The Basics of a Python Script
```python
# This is a comment — Python ignores it
# Use comments to explain WHY, not WHAT

# Python executes top to bottom, line by line
print("Line 1")   # This runs first
print("Line 2")   # This runs second
print("Line 3")   # This runs third

# Indentation MATTERS in Python — use 4 spaces (not tabs)
# Wrong:
if True:
print("Error!")   # IndentationError — not indented

# Right:
if True:
    print("Correct!")   # 4 spaces inside the block
```

### Python's Structure Philosophy
```python
# Python reads like English — that's intentional
# No semicolons needed at end of lines (unlike C/Java)
# No curly braces {} for blocks — indentation defines blocks
# No need to declare variable types — Python figures it out

x = 10          # x is an integer — Python knows this automatically
y = "hello"     # y is a string
z = [1, 2, 3]   # z is a list
```

---

## 3. VARIABLES & DATA TYPES

### What is a Variable?
> A variable is a **named container** that holds data. Think of it like a labeled box — you put something in, you can get it out later using the label.

```python
# Storing data in variables
target_ip = "192.168.1.1"        # String (text)
port       = 80                   # Integer (whole number)
is_open    = True                 # Boolean (True/False)
response_time = 0.43              # Float (decimal number)
raw_data   = b"\x90\x90\x41"     # Bytes (raw binary)
nothing    = None                 # NoneType (empty/no value)

# Naming rules:
# ✅ Use lowercase with underscores (snake_case): target_host, open_ports
# ❌ Don't start with numbers: 1target = bad
# ❌ Don't use Python keywords: if, for, while, class, etc.
```

### The 6 Core Data Types
| Type | Example | Used For |
|------|---------|----------|
| `int` | `80`, `443`, `65535` | Port numbers, counts |
| `float` | `3.14`, `0.001` | Timeouts, delays |
| `str` | `"admin"`, `'192.168.1.1'` | IPs, URLs, usernames |
| `bool` | `True`, `False` | Flags, conditions |
| `bytes` | `b"\x90\x41"` | Raw payloads, binary data |
| `NoneType` | `None` | Empty results, unset values |

### Checking and Converting Types
```python
# Check a variable's type
port = 8080
print(type(port))           # <class 'int'>

username = "admin"
print(type(username))       # <class 'str'>

# Convert between types (type casting)
port_str  = str(8080)       # int → str  : "8080"
port_int  = int("8080")     # str → int  : 8080
port_float = float("8080")  # str → float: 8080.0

# Practical example: getting a port from user input
raw_input = "443"           # input() always gives string
port = int(raw_input)       # convert to int for math/comparison
print(port + 1)             # 444

# Check if something is a specific type
print(isinstance(port, int))    # True
print(isinstance(port, str))    # False
```

### Multiple Assignment (Shortcut)
```python
# Assign multiple variables at once
ip, port, protocol = "10.10.10.1", 443, "https"

# Swap two variables (Python magic)
a = "host1"
b = "host2"
a, b = b, a
print(a)   # host2
print(b)   # host1

# Assign the same value to multiple variables
open1 = open2 = open3 = False
```

---

## 4. STRINGS — THE MOST IMPORTANT DATA TYPE IN SECURITY

> **Why strings matter in security:** Almost everything in security involves strings — IP addresses, URLs, passwords, payloads, headers, responses. Master strings and you master 70% of security scripting.

### Creating Strings
```python
# Single or double quotes — same thing
host = 'example.com'
host = "example.com"

# Triple quotes — for multi-line strings
payload = """
<script>
  alert('XSS')
</script>
"""

# Raw strings — backslashes are literal (useful for regex and payloads)
path    = r"C:\Users\Admin\Documents"   # r prefix = raw
pattern = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"  # regex IP pattern
```

### String Formatting — 3 Ways (Learn f-strings, use them always)
```python
ip   = "192.168.1.1"
port = 80

# Method 1: Old style (don't use)
url = "http://%s:%d" % (ip, port)

# Method 2: .format() (okay)
url = "http://{}:{}".format(ip, port)

# Method 3: f-strings (BEST — use this always)
url = f"http://{ip}:{port}"
print(url)   # http://192.168.1.1:80

# f-strings can do math and call functions inside {}
print(f"Port: {port * 2}")           # Port: 160
print(f"Host: {ip.upper()}")         # Host: 192.168.1.1 (already uppercase)
print(f"Length: {len(url)}")         # Length: 22
```

### Essential String Methods (Use These Constantly)
```python
payload = "  GET /admin HTTP/1.1  "
username = "Admin"
url = "http://example.com/login?user=guest"

# ── Cleaning ──────────────────────────────────────────
payload.strip()         # Remove whitespace from both ends: "GET /admin HTTP/1.1"
payload.lstrip()        # Remove left whitespace only
payload.rstrip()        # Remove right whitespace only

# ── Case ──────────────────────────────────────────────
username.lower()        # "admin"
username.upper()        # "ADMIN"
username.title()        # "Admin" (capitalize first letter)

# ── Searching ─────────────────────────────────────────
url.find("login")       # Returns index: 23 (where "login" starts)
url.find("xyz")         # Returns -1 if not found
"admin" in url          # False
"login" in url          # True
url.count("=")          # 1 (how many times = appears)
url.startswith("http")  # True
url.endswith(".com/login?user=guest")  # True

# ── Replacing ─────────────────────────────────────────
url.replace("guest", "admin")    # Replace guest with admin in URL
url.replace("http", "https")     # Upgrade to HTTPS

# ── Splitting & Joining ───────────────────────────────
# Split string into a list
ip = "192.168.1.100"
parts = ip.split(".")           # ['192', '168', '1', '100']
print(parts[0])                 # '192' (first octet)

# Split on multiple lines (reading wordlists!)
wordlist = "admin\npassword\nroot\n123456"
passwords = wordlist.split("\n")    # ['admin', 'password', 'root', '123456']

# Join a list back into a string
parts = ["192", "168", "1", "100"]
ip = ".".join(parts)            # "192.168.1.100"

hosts = ["host1", "host2", "host3"]
result = ", ".join(hosts)       # "host1, host2, host3"

# ── Checking Content ──────────────────────────────────
"123".isdigit()         # True — useful for validating port input
"admin".isalpha()       # True — only letters
"admin123".isalnum()    # True — letters and numbers
"  ".isspace()          # True — all whitespace

# ── Encoding (critical for security work) ─────────────
text = "hello"
text.encode("utf-8")     # b'hello' — string to bytes
text.encode("utf-16")    # b'\xff\xfeh\x00e\x00l\x00l\x00o\x00'

data = b"hello"
data.decode("utf-8")     # "hello" — bytes to string
```

### String Slicing — Extracting Parts
```python
# Syntax: string[start:end:step]
# Indexes start at 0
# Negative indexes count from the end

url = "http://example.com/admin"
#      0123456789...

url[0]         # "h" — first character
url[-1]        # "n" — last character
url[0:7]       # "http://" — characters 0 to 6
url[7:]        # "example.com/admin" — from index 7 to end
url[:7]        # "http://" — from start to index 6
url[-5:]       # "admin" — last 5 characters
url[::2]       # every 2nd character
url[::-1]      # reverse the string: "nimda/moc.elpmaxe//:ptth"

# Practical uses
response = "HTTP/1.1 200 OK"
status_code = response[9:12]     # "200"
print(int(status_code))          # 200 as integer
```

### Bytes vs Strings (Critical for Security!)
```python
# Strings = human-readable text (Unicode)
# Bytes = raw binary data (what actually travels over the network)

# You MUST understand this difference when doing network security work

text  = "hello"            # str  — human readable
data  = b"hello"           # bytes — raw bytes
hex_  = "\x68\x65\x6c\x6c\x6f"  # also "hello" in hex escapes

# Convert between them
text.encode("utf-8")       # str → bytes: b'hello'
data.decode("utf-8")       # bytes → str: 'hello'

# Payloads are usually bytes
shellcode = b"\x90\x90\x90\xcc"   # NOP sled + INT3
payload = b"A" * 100              # 100 A's (buffer overflow testing)
payload = b"\x41" * 100          # Same thing (0x41 = 'A' in ASCII)

# When reading from network (sockets) you get bytes
# When printing or processing, convert to string

# Checking byte values
data = b"GET / HTTP/1.1\r\n"
print(len(data))           # 16 — length in bytes
print(data[0])             # 71 — ASCII value of 'G'
print(chr(data[0]))        # 'G' — convert to character
```

---

## 5. NUMBERS & MATH

```python
# Integer operations
10 + 3    # 13  — addition
10 - 3    # 7   — subtraction
10 * 3    # 30  — multiplication
10 / 3    # 3.333... — division (always returns float)
10 // 3   # 3   — floor division (integer result)
10 % 3    # 1   — modulo (remainder)
10 ** 3   # 1000 — power/exponent
-10       # -10 — negation

# Shorthand assignment
x = 10
x += 5    # x = x + 5  → 15
x -= 3    # x = x - 3  → 12
x *= 2    # x = x * 2  → 24
x //= 5   # x = x // 5 → 4

# Bitwise operators (important for networking and binary exploitation)
0b1010 & 0b1100   # 8  — AND (0b1000)
0b1010 | 0b1100   # 14 — OR  (0b1110)
0b1010 ^ 0b1100   # 6  — XOR (0b0110)  ← used in simple encryption!
~0b1010           # -11 — NOT (invert all bits)
0b1010 << 1       # 20 — left shift (multiply by 2)
0b1010 >> 1       # 5  — right shift (divide by 2)

# Hex and binary literals
port   = 0x1F90        # hex for 8080
flag   = 0b11111111    # binary for 255
print(hex(255))        # '0xff'
print(bin(255))        # '0b11111111'
print(oct(255))        # '0o377'

# Number formatting (useful for displaying addresses)
print(f"{255:#010x}")  # '0x000000ff' — zero-padded hex
print(f"{8080:>6}")    # '  8080'    — right-aligned, width 6

# Useful math functions
abs(-5)        # 5   — absolute value
round(3.7)     # 4   — round to nearest integer
round(3.14159, 2)  # 3.14 — round to 2 decimal places
max(1, 5, 3)   # 5
min(1, 5, 3)   # 1
```

---

## 6. BOOLEANS & COMPARISONS

### Comparison Operators
```python
# These return True or False
10 == 10      # True  — equal
10 != 10      # False — not equal
10 > 5        # True  — greater than
10 < 5        # False — less than
10 >= 10      # True  — greater than or equal
10 <= 9       # False — less than or equal

# ⚠️ Common Mistake:
# = is ASSIGNMENT (x = 5)
# == is COMPARISON (x == 5 → True/False)
x = 5          # sets x to 5
x == 5         # checks if x equals 5 → True
```

### Logical Operators
```python
# and — BOTH must be True
port = 443
is_https = True
if port == 443 and is_https:
    print("Secure connection")

# or — AT LEAST ONE must be True
port = 8080
if port == 80 or port == 8080:
    print("HTTP port found")

# not — reverses True/False
is_filtered = False
if not is_filtered:
    print("Port is open!")

# Combining
port = 443
service = "https"
if (port == 443 or port == 8443) and service == "https":
    print("HTTPS confirmed")
```

### Truthy and Falsy Values
> **Critical concept:** In Python, many values are treated as True or False even if they're not booleans.

```python
# These are FALSY (treated as False):
False
None
0
0.0
""          # empty string
[]          # empty list
{}          # empty dict
()          # empty tuple

# Everything else is TRUTHY (treated as True):
True
1
"hello"
[1, 2, 3]
{"key": "value"}

# Why this matters in security scripting:
response = ""   # empty = got nothing back
if response:
    print("Got data")
else:
    print("Empty response — maybe filtered?")   # This runs

results = []    # empty list = nothing found
if results:
    print("Found vulnerabilities!")
else:
    print("Nothing found")   # This runs
```

---

## 7. GETTING INPUT & SHOWING OUTPUT

### print() — Displaying Information
```python
# Basic print
print("Scanning target...")

# Print multiple things
print("IP:", "192.168.1.1", "Port:", 80)   # IP: 192.168.1.1 Port: 80

# Control separator and end character
print("192.168.1.1", "80", sep=":")        # 192.168.1.1:80
print("Scanning", end="... ")              # No newline at end
print("Done!")                             # Scanning... Done!

# Print with f-string (best way)
ip   = "10.10.10.1"
port = 443
status = "OPEN"
print(f"[+] {ip}:{port} → {status}")       # [+] 10.10.10.1:443 → OPEN

# Standard security tool output style
print("[*] Starting scan...")              # [*] = info
print("[+] Found open port: 80")          # [+] = success/found
print("[-] Port 443 closed")              # [-] = negative/closed
print("[!] Error connecting to host")     # [!] = warning/error

# Print formatted table
print(f"{'IP':<15} {'PORT':<8} {'STATUS':<10}")
print("-" * 33)
print(f"{'10.10.10.1':<15} {'80':<8} {'OPEN':<10}")
print(f"{'10.10.10.1':<15} {'443':<8} {'FILTERED':<10}")
# Output:
# IP              PORT     STATUS
# ---------------------------------
# 10.10.10.1      80       OPEN
# 10.10.10.1      443      FILTERED
```

### input() — Getting User Input
```python
# Get input from the user (always returns a string)
target = input("Enter target IP: ")
print(f"Scanning {target}")

# Convert to correct type
port = int(input("Enter port number: "))

# Input with validation
raw = input("Enter port (1-65535): ")
if raw.isdigit():
    port = int(raw)
    if 1 <= port <= 65535:
        print(f"Valid port: {port}")
    else:
        print("Port out of range!")
else:
    print("Not a number!")

# ⚠️ Security Note:
# input() from users should ALWAYS be validated before use
# Never pass user input directly to os.system(), eval(), or SQL queries
```

### Command-Line Arguments (sys.argv)
```python
# Running: python3 scanner.py 192.168.1.1 80
import sys

print(sys.argv)         # ['scanner.py', '192.168.1.1', '80']
print(sys.argv[0])      # 'scanner.py'  — script name
print(sys.argv[1])      # '192.168.1.1' — first argument
print(sys.argv[2])      # '80'          — second argument

# Safe way to use argv
if len(sys.argv) < 3:
    print(f"Usage: python3 {sys.argv[0]} <IP> <PORT>")
    sys.exit(1)

target = sys.argv[1]
port   = int(sys.argv[2])
print(f"[*] Scanning {target}:{port}")
```

---

## 8. LISTS — ORDERED COLLECTIONS

> **What is a list?** An ordered, changeable collection of items. Like a numbered to-do list — each item has a position (index), and you can add, remove, or change items.

### Creating Lists
```python
# List of open ports
open_ports  = [80, 443, 22, 8080]

# List of strings
hosts       = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]

# Mixed types (works, but usually avoid)
mixed       = [80, "http", True, None]

# Empty list (build it up later)
found_hosts = []

# List from range (generate sequential numbers)
ports_1_100  = list(range(1, 101))          # [1, 2, 3, ..., 100]
all_ports    = list(range(1, 65536))        # all valid ports
```

### Accessing Items (Indexing & Slicing)
```python
ports = [21, 22, 80, 443, 8080, 8443]
#         0   1   2   3    4     5   ← positive index
#        -6  -5  -4  -3   -2    -1  ← negative index

ports[0]       # 21    — first item
ports[-1]      # 8443  — last item
ports[2]       # 80
ports[1:4]     # [22, 80, 443] — items at index 1, 2, 3
ports[:3]      # [21, 22, 80]  — first 3 items
ports[3:]      # [443, 8080, 8443] — from index 3 onward
ports[::2]     # [21, 80, 8080] — every 2nd item
```

### Modifying Lists
```python
ports = [80, 443, 22]

# Add items
ports.append(8080)           # Add to END: [80, 443, 22, 8080]
ports.insert(0, 21)          # Add at index 0: [21, 80, 443, 22, 8080]
ports.extend([3306, 5432])   # Add multiple: [21, 80, 443, 22, 8080, 3306, 5432]

# Remove items
ports.remove(22)      # Remove by VALUE (removes first occurrence)
del ports[0]          # Remove by INDEX
popped = ports.pop()  # Remove and RETURN last item
popped = ports.pop(1) # Remove and return item at index 1

# Change an item
ports[0] = 8080       # Replace first item

# Clear everything
ports.clear()         # → []
```

### Useful List Operations
```python
ports = [443, 80, 8080, 22, 443, 80]

# Search
80 in ports              # True
9000 in ports            # False
ports.index(443)         # 0 — index of first occurrence
ports.count(80)          # 2 — how many times 80 appears

# Sort and reverse
ports.sort()             # [22, 80, 80, 443, 443, 8080] — sort in place
ports.sort(reverse=True) # [8080, 443, 443, 80, 80, 22] — descending
sorted_ports = sorted(ports)  # Return NEW sorted list (original unchanged)
ports.reverse()          # Reverse in place

# Length
len(ports)               # 6

# Deduplication — remove duplicates
ports = [443, 80, 8080, 22, 443, 80]
unique_ports = list(set(ports))   # [443, 80, 8080, 22] — order not guaranteed

# Join list into string (output formatting)
port_list = [80, 443, 8080]
print(", ".join(str(p) for p in port_list))   # "80, 443, 8080"
```

### List Comprehensions — Powerful One-Liners
```python
# Normal way to build a list
open_ports = []
for port in range(1, 1025):
    open_ports.append(port)

# List comprehension — same thing, one line
open_ports = [port for port in range(1, 1025)]

# With a condition (filter)
high_ports = [port for port in range(1, 65536) if port > 1024]

# Transform items
ports_str  = [str(port) for port in [80, 443, 8080]]   # ['80', '443', '8080']
ports_hex  = [hex(port) for port in [80, 443, 8080]]   # ['0x50', '0x1bb', '0x1f90']

# Practical: read a wordlist into a list (remove blank lines)
with open("wordlist.txt") as f:
    words = [line.strip() for line in f if line.strip()]
```

---

## 9. DICTIONARIES — KEY-VALUE STORAGE

> **What is a dictionary?** A collection of key-value pairs — like a real dictionary where you look up a word (key) to get its definition (value). Perfect for storing structured data like scan results.

### Creating Dictionaries
```python
# Basic dictionary
target = {
    "ip":       "10.10.10.1",
    "hostname": "dc01.corp.local",
    "os":       "Windows Server 2019",
    "ports":    [80, 443, 445, 5985]
}

# Empty dictionary (fill it later)
results = {}

# Dictionary with mixed value types
service = {
    "port":    443,
    "name":    "https",
    "open":    True,
    "banner":  None
}
```

### Accessing & Modifying
```python
target = {"ip": "10.10.10.1", "port": 80, "status": "open"}

# Access values
print(target["ip"])           # "10.10.10.1"
print(target["port"])         # 80

# ⚠️ This crashes if key doesn't exist:
print(target["banner"])       # KeyError!

# Safe access with .get() — returns None (or default) if key missing
print(target.get("banner"))           # None — no crash
print(target.get("banner", "N/A"))    # "N/A" — custom default

# Add or update
target["banner"] = "Apache/2.4.51"   # add new key
target["port"] = 8080                 # update existing key

# Delete
del target["status"]                  # remove key
removed = target.pop("port")          # remove + return value
```

### Iterating Dictionaries
```python
scan_results = {
    "22":  "ssh — OpenSSH 8.9",
    "80":  "http — Apache 2.4",
    "443": "https — nginx 1.21"
}

# Loop through keys
for port in scan_results:
    print(port)             # 22, 80, 443

# Loop through values
for service in scan_results.values():
    print(service)          # ssh — OpenSSH 8.9, etc.

# Loop through both (MOST COMMON)
for port, service in scan_results.items():
    print(f"Port {port}: {service}")
# Port 22: ssh — OpenSSH 8.9
# Port 80: http — Apache 2.4
# Port 443: https — nginx 1.21

# Check if key exists
if "80" in scan_results:
    print("HTTP is open!")
```

### Useful Dictionary Operations
```python
d = {"a": 1, "b": 2, "c": 3}

d.keys()               # dict_keys(['a', 'b', 'c'])
d.values()             # dict_values([1, 2, 3])
d.items()              # dict_items([('a', 1), ('b', 2), ('c', 3)])
len(d)                 # 3

# Merge two dicts
extra = {"d": 4, "e": 5}
d.update(extra)        # d now has a, b, c, d, e
merged = {**d, **extra}  # Another way to merge (Python 3.5+)

# Dict comprehension
ports = [22, 80, 443]
status = {str(port): "open" for port in ports}
# {'22': 'open', '80': 'open', '443': 'open'}
```

### Nested Dictionaries (Real-World Scan Results)
```python
# Storing complex scan results
scan = {
    "10.10.10.1": {
        "hostname": "dc01",
        "open_ports": {
            22:  {"service": "ssh",   "version": "OpenSSH 8.9"},
            80:  {"service": "http",  "version": "Apache 2.4"},
            445: {"service": "smb",   "version": "Samba 4.16"}
        }
    },
    "10.10.10.2": {
        "hostname": "web01",
        "open_ports": {
            80:  {"service": "http",  "version": "nginx 1.21"},
            443: {"service": "https", "version": "nginx 1.21"}
        }
    }
}

# Access nested data
print(scan["10.10.10.1"]["hostname"])                    # dc01
print(scan["10.10.10.1"]["open_ports"][22]["version"])   # OpenSSH 8.9

# Loop through nested
for ip, data in scan.items():
    print(f"\n[+] Host: {ip} ({data['hostname']})")
    for port, svc in data["open_ports"].items():
        print(f"    {port}/{svc['service']} — {svc['version']}")
```

---

## 10. TUPLES & SETS

### Tuples — Immutable Lists
> **What is a tuple?** Like a list, but you **cannot change it** after creation. Use tuples for data that shouldn't change — coordinates, credentials, config values.

```python
# Create a tuple
creds    = ("admin", "password123")     # username, password pair
endpoint = ("192.168.1.1", 443)         # IP, port pair (very common!)
rgb      = (255, 0, 0)                  # immutable color

# Access (same as list)
print(creds[0])          # "admin"
print(endpoint[1])       # 443

# Unpack (extremely useful)
username, password = creds
ip, port = endpoint
print(f"Connecting to {ip}:{port} as {username}")

# ⚠️ You cannot change a tuple
creds[0] = "root"        # TypeError: 'tuple' object does not support item assignment

# Why use tuple over list?
# - Faster than lists
# - Signals "this data should not change"
# - Can be used as dictionary keys (lists cannot)
# - Functions often return tuples

# Tuple of credentials to try
credential_pairs = [
    ("admin", "admin"),
    ("admin", "password"),
    ("root", "root"),
    ("admin", "123456")
]
for username, password in credential_pairs:
    print(f"Trying {username}:{password}")
```

### Sets — Unique Collections
> **What is a set?** An unordered collection of **unique** values. Perfect for deduplication and membership testing.

```python
# Sets automatically remove duplicates
found_ips = {"10.0.0.1", "10.0.0.2", "10.0.0.1", "10.0.0.3"}
print(found_ips)    # {'10.0.0.1', '10.0.0.2', '10.0.0.3'} — duplicates removed

# Create from list (deduplication trick)
ports_with_dupes = [80, 443, 80, 8080, 443, 22]
unique_ports = set(ports_with_dupes)     # {80, 443, 8080, 22}
unique_list  = list(set(ports_with_dupes))  # back to list

# Add / remove
unique_ports.add(3306)       # add one item
unique_ports.remove(22)      # remove (raises error if not found)
unique_ports.discard(9999)   # remove (no error if not found)

# Membership check — VERY FAST (faster than list)
if 80 in unique_ports:
    print("HTTP open!")

# Set operations (extremely useful for comparing scan results)
scan1_ports = {22, 80, 443, 3306}
scan2_ports = {22, 80, 8080, 3389}

# Ports open in BOTH scans
both_open  = scan1_ports & scan2_ports          # {22, 80}
both_open  = scan1_ports.intersection(scan2_ports)

# Ports open in EITHER scan
any_open   = scan1_ports | scan2_ports          # {22, 80, 443, 3306, 8080, 3389}
any_open   = scan1_ports.union(scan2_ports)

# Ports only in scan1 (not in scan2)
only_scan1 = scan1_ports - scan2_ports          # {443, 3306}
only_scan1 = scan1_ports.difference(scan2_ports)

# Ports in one OR the other, but NOT both
changed    = scan1_ports ^ scan2_ports          # {443, 3306, 8080, 3389}
```

---

## 11. CONTROL FLOW — MAKING DECISIONS

### if / elif / else
```python
port = 443

# Basic if
if port == 80:
    print("HTTP")

# if-else
if port == 443:
    print("HTTPS — encrypted")
else:
    print("Unknown port")

# if-elif-else (multiple conditions)
if port == 22:
    print("SSH")
elif port == 80:
    print("HTTP")
elif port == 443:
    print("HTTPS")
elif port == 445:
    print("SMB")
elif port == 3389:
    print("RDP")
else:
    print(f"Unknown service on port {port}")

# One-line if (ternary) — for simple cases
status = "open" if port == 443 else "unknown"
print(status)   # "open"
```

### Practical Decision Making
```python
def classify_port(port):
    """Classify a port by common service."""
    well_known = {
        21: "FTP",   22: "SSH",   23: "Telnet",
        25: "SMTP",  53: "DNS",   80: "HTTP",
        110: "POP3", 139: "NetBIOS", 143: "IMAP",
        443: "HTTPS", 445: "SMB", 993: "IMAPS",
        1433: "MSSQL", 3306: "MySQL", 3389: "RDP",
        5432: "PostgreSQL", 5985: "WinRM", 6379: "Redis",
        8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB"
    }
    return well_known.get(port, "Unknown")

print(classify_port(445))     # SMB
print(classify_port(9999))    # Unknown

# Practical scan result handling
response_code = 200

if response_code == 200:
    print("[+] Page found!")
elif response_code == 301 or response_code == 302:
    print("[>] Redirect — follow it")
elif response_code == 401:
    print("[!] Authentication required — try credentials")
elif response_code == 403:
    print("[!] Forbidden — try bypass techniques")
elif response_code == 404:
    print("[-] Not found")
elif response_code == 500:
    print("[!] Server error — might be injectable!")
else:
    print(f"[?] Unexpected response: {response_code}")
```

### match / case (Python 3.10+ — Modern Switch)
```python
port = 445

match port:
    case 22:
        print("SSH")
    case 80 | 8080:          # OR — match either
        print("HTTP")
    case 443 | 8443:
        print("HTTPS")
    case 445:
        print("SMB — check for null session!")
    case _:                   # default (like else)
        print(f"Port {port} — check manually")
```

---

## 12. LOOPS — DOING THINGS REPEATEDLY

### for Loop — Iterate Over a Sequence
```python
# Loop through a list
targets = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
for ip in targets:
    print(f"[*] Scanning {ip}")

# Loop through a range of numbers
for port in range(1, 1025):        # 1 to 1024 (well-known ports)
    print(f"Checking port {port}")

# range() details:
range(10)          # 0, 1, 2, ..., 9
range(1, 11)       # 1, 2, 3, ..., 10
range(0, 100, 10)  # 0, 10, 20, ..., 90 (step=10)
range(10, 0, -1)   # 10, 9, 8, ..., 1 (count down)

# Loop with index (enumerate)
ports = [22, 80, 443, 8080]
for index, port in enumerate(ports):
    print(f"{index}: Port {port}")
# 0: Port 22
# 1: Port 80
# 2: Port 443
# 3: Port 8080

# Loop through string characters
for char in "admin":
    print(char)    # a, d, m, i, n
```

### while Loop — Keep Going Until Condition is False
```python
# Basic while loop
attempts = 0
max_attempts = 3

while attempts < max_attempts:
    print(f"Attempt {attempts + 1}")
    attempts += 1

# Infinite loop with break (common in network tools)
import socket
# Pseudocode example:
while True:
    data = "..."      # receive from socket
    if not data:
        break         # connection closed — exit loop
    print(f"Received: {data}")

# Password brute force pattern
passwords = ["admin", "password", "123456", "letmein"]
target_hash = "5f4dcc3b5aa765d61d8327deb882cf99"  # MD5 of "password"
found = False

i = 0
while i < len(passwords) and not found:
    import hashlib
    h = hashlib.md5(passwords[i].encode()).hexdigest()
    if h == target_hash:
        print(f"[+] Found: {passwords[i]}")
        found = True
    i += 1
```

### break, continue, else in Loops
```python
# break — stop the loop immediately
ports = [21, 22, 80, 443, 8080]
for port in ports:
    if port == 80:
        print(f"[+] Found HTTP on port {port}")
        break           # Stop — no need to check more
    print(f"[-] {port} not HTTP")

# continue — skip this iteration, go to next
for port in range(1, 10):
    if port % 2 == 0:   # even number
        continue        # skip even ports
    print(f"Odd port: {port}")   # 1, 3, 5, 7, 9

# else on a loop — runs ONLY if loop completed WITHOUT break
for port in [22, 443, 8080]:
    if port == 80:
        print("HTTP found!")
        break
else:
    print("No HTTP found in port list")  # This runs because 80 wasn't in list

# Practical: search for a specific service
target_service = "smb"
services = {"22": "ssh", "80": "http", "443": "https"}

for port, service in services.items():
    if service == target_service:
        print(f"[+] SMB found on port {port}")
        break
else:
    print("[-] SMB not found in scan results")
```

### Nested Loops (Scanning Multiple Hosts and Ports)
```python
hosts = ["192.168.1.1", "192.168.1.2"]
ports = [22, 80, 443]

for host in hosts:
    print(f"\n[*] Scanning {host}")
    for port in ports:
        # In real code, this would actually try to connect
        print(f"    Checking {host}:{port}")

# List comprehension with nested loop
combinations = [(host, port) for host in hosts for port in ports]
# [('192.168.1.1', 22), ('192.168.1.1', 80), ...]
```

---

## 13. FUNCTIONS — REUSABLE BLOCKS OF CODE

> **What is a function?** A named block of code that performs a task. You write it once, call it many times. Essential for writing clean, reusable security tools.

### Defining and Calling Functions
```python
# Basic function — no input, no output
def banner():
    print("=" * 40)
    print("  My Port Scanner v1.0")
    print("=" * 40)

banner()    # Call the function

# Function with parameters (input)
def scan_port(host, port):
    print(f"[*] Scanning {host}:{port}")

scan_port("192.168.1.1", 80)     # Call with arguments

# Function with return value (output)
def get_service(port):
    services = {22: "SSH", 80: "HTTP", 443: "HTTPS", 445: "SMB"}
    return services.get(port, "Unknown")

service = get_service(443)
print(service)      # HTTPS
```

### Default Parameters
```python
# Parameters with default values
def connect(host, port=80, timeout=3):
    print(f"Connecting to {host}:{port} (timeout: {timeout}s)")

connect("10.0.0.1")              # Uses defaults: port=80, timeout=3
connect("10.0.0.1", 443)         # port=443, timeout=3
connect("10.0.0.1", 443, 10)     # port=443, timeout=10
connect("10.0.0.1", timeout=10)  # port=80, timeout=10 (keyword arg)
```

### *args and **kwargs — Flexible Parameters
```python
# *args — accept any number of positional arguments (becomes a tuple)
def scan_ports(host, *ports):
    for port in ports:
        print(f"Checking {host}:{port}")

scan_ports("10.0.0.1", 22, 80, 443, 8080)   # Pass any number of ports

# **kwargs — accept any number of keyword arguments (becomes a dict)
def create_request(**headers):
    for key, value in headers.items():
        print(f"{key}: {value}")

create_request(
    Host="example.com",
    User_Agent="Mozilla/5.0",
    Cookie="session=abc123"
)
```

### Return Values
```python
# Return a single value
def is_valid_ip(ip):
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)

print(is_valid_ip("192.168.1.1"))    # True
print(is_valid_ip("999.0.0.1"))      # False
print(is_valid_ip("not_an_ip"))      # False

# Return multiple values (returns a tuple)
def scan_host(host):
    open_ports = [80, 443]       # pretend we scanned
    hostname   = "web01"         # pretend we resolved
    return open_ports, hostname  # returns tuple

ports, name = scan_host("10.0.0.1")  # unpack tuple
print(ports)    # [80, 443]
print(name)     # "web01"

# Return early on failure
def read_wordlist(filepath):
    try:
        with open(filepath) as f:
            return [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print(f"[!] File not found: {filepath}")
        return []   # Return empty list on failure (don't return None)

words = read_wordlist("passwords.txt")
if not words:
    print("No passwords loaded!")
```

### Docstrings — Documenting Functions
```python
def crack_hash(hash_value, wordlist_path, hash_type="md5"):
    """
    Attempt to crack a hash using a wordlist.

    Args:
        hash_value (str): The hash to crack (hex string)
        wordlist_path (str): Path to the wordlist file
        hash_type (str): Hash algorithm: 'md5', 'sha1', 'sha256' (default: 'md5')

    Returns:
        str: The plaintext if found, None if not found
    """
    import hashlib
    try:
        with open(wordlist_path) as f:
            for line in f:
                word = line.strip()
                h = hashlib.new(hash_type, word.encode()).hexdigest()
                if h == hash_value:
                    return word
    except FileNotFoundError:
        print(f"[!] Wordlist not found: {wordlist_path}")
    return None

# Access documentation
help(crack_hash)
print(crack_hash.__doc__)
```

### Lambda — Small Anonymous Functions
```python
# Lambda syntax: lambda arguments: expression
# Use for short, simple, one-time functions

# Sort ports by numeric value
ports = ["443", "22", "8080", "80"]
ports.sort(key=lambda x: int(x))
print(ports)    # ['22', '80', '443', '8080']

# Sort scan results by port number
results = [("443", "https"), ("22", "ssh"), ("80", "http")]
results.sort(key=lambda x: int(x[0]))
print(results)  # [('22', 'ssh'), ('80', 'http'), ('443', 'https')]

# Filter — get only open HTTP ports
all_results = [(80, "open"), (443, "open"), (22, "filtered"), (8080, "open")]
http_open = list(filter(lambda x: x[1] == "open", all_results))
# [(80, 'open'), (443, 'open'), (8080, 'open')]

# Map — transform each item
ports = [80, 443, 8080]
port_strings = list(map(lambda p: f":{p}", ports))
# [':80', ':443', ':8080']
```

---

## 14. FILE OPERATIONS — READ & WRITE

> **Why files matter:** Security tools constantly read wordlists, write scan results, parse config files, and log output. File I/O is fundamental.

### Reading Files
```python
# ── Method 1: Read entire file at once ────────────────
with open("wordlist.txt", "r") as f:
    content = f.read()            # entire file as one string
print(content)

# ── Method 2: Read line by line (BEST for large files) ─
with open("wordlist.txt", "r") as f:
    for line in f:                # memory efficient
        word = line.strip()       # remove \n at end
        if word:                  # skip empty lines
            print(word)

# ── Method 3: Read all lines into a list ──────────────
with open("wordlist.txt", "r") as f:
    lines = f.readlines()         # ['admin\n', 'password\n', ...]
    lines = [l.strip() for l in f.readlines() if l.strip()]  # clean version

# ── One-liner to load a wordlist ──────────────────────
words = open("wordlist.txt").read().splitlines()   # quick and dirty

# ── Practical: Load and use a password list ───────────
def load_wordlist(path):
    """Load a wordlist file, one word per line."""
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print(f"[!] Wordlist not found: {path}")
        return []

passwords = load_wordlist("/usr/share/wordlists/rockyou.txt")
print(f"[*] Loaded {len(passwords)} passwords")
```

### Writing Files
```python
# ── Write (overwrites file) ───────────────────────────
with open("results.txt", "w") as f:
    f.write("Scan Results\n")
    f.write("=" * 40 + "\n")
    f.write("10.0.0.1:80 — OPEN\n")

# ── Append (adds to existing file) ───────────────────
with open("results.txt", "a") as f:
    f.write("10.0.0.1:443 — OPEN\n")

# ── Write multiple lines ──────────────────────────────
open_ports = [22, 80, 443, 8080]
with open("open_ports.txt", "w") as f:
    f.writelines(f"{port}\n" for port in open_ports)

# ── Write scan results in a useful format ─────────────
results = {
    "10.0.0.1": [22, 80, 443],
    "10.0.0.2": [80, 8080],
}

with open("scan_output.txt", "w") as f:
    f.write(f"Scan completed\n{'='*40}\n")
    for ip, ports in results.items():
        f.write(f"\nHost: {ip}\n")
        for port in ports:
            f.write(f"  - Port {port} OPEN\n")

print("[+] Results saved to scan_output.txt")
```

### JSON Files — Structured Data Storage
```python
import json

# Write scan results as JSON
results = {
    "scan_date": "2024-01-15",
    "target":    "192.168.1.0/24",
    "hosts": {
        "192.168.1.1": {"ports": [22, 80, 443], "os": "Linux"},
        "192.168.1.2": {"ports": [3389, 445],   "os": "Windows"}
    }
}

# Save to file
with open("scan.json", "w") as f:
    json.dump(results, f, indent=4)    # indent=4 for pretty printing

# Load from file
with open("scan.json", "r") as f:
    loaded = json.load(f)

print(loaded["hosts"]["192.168.1.1"]["ports"])   # [22, 80, 443]

# JSON string (not file) — for API responses
json_string = '{"status": "open", "port": 80}'
data = json.loads(json_string)     # parse JSON string → dict
print(data["status"])              # "open"

back_to_string = json.dumps(data)  # dict → JSON string
```

### File Paths — Using pathlib (Modern Way)
```python
from pathlib import Path

# Create path objects
wordlist = Path("/usr/share/wordlists/rockyou.txt")
output   = Path("results") / "scan.txt"    # Path joining

# Check existence
print(wordlist.exists())     # True/False
print(wordlist.is_file())    # True/False
print(wordlist.is_dir())     # True/False

# Create directories
Path("results").mkdir(exist_ok=True)           # create 'results' folder
Path("results/logs").mkdir(parents=True, exist_ok=True)  # create nested

# File info
print(wordlist.name)         # 'rockyou.txt'
print(wordlist.stem)         # 'rockyou'
print(wordlist.suffix)       # '.txt'
print(wordlist.parent)       # '/usr/share/wordlists'
print(wordlist.stat().st_size)  # file size in bytes

# Find files matching a pattern
log_dir = Path("/var/log")
for log_file in log_dir.glob("*.log"):      # all .log files
    print(log_file)

for py_file in Path(".").rglob("*.py"):     # recursive
    print(py_file)
```

---

## 15. ERROR HANDLING — WHEN THINGS BREAK

> **Why this matters:** Network connections fail, files don't exist, servers timeout, users type wrong input. Without error handling, your tool crashes. With it, it keeps running and tells you what went wrong.

### try / except — Catching Errors
```python
# Without error handling — crashes on bad input
port = int("abc")    # ValueError: invalid literal for int()

# With error handling — graceful failure
try:
    port = int("abc")
except ValueError:
    print("[!] Invalid port — must be a number")
    port = 80    # Use default

# Catch specific errors (always prefer this over bare except)
try:
    with open("passwords.txt") as f:
        data = f.read()
except FileNotFoundError:
    print("[!] passwords.txt not found")
except PermissionError:
    print("[!] No permission to read file")
except Exception as e:
    print(f"[!] Unexpected error: {e}")

# Catch multiple exceptions in one line
try:
    value = int(input("Port: "))
except (ValueError, EOFError):
    print("[!] Invalid input")
```

### try / except / else / finally
```python
try:
    # Code that might fail
    result = 10 / 2

except ZeroDivisionError:
    # Runs if the error occurs
    print("[!] Cannot divide by zero")
    result = 0

else:
    # Runs ONLY if NO exception occurred
    print(f"[+] Success: {result}")

finally:
    # ALWAYS runs — use for cleanup
    print("[*] Operation complete")

# Practical network example
import socket

def check_port(host, port, timeout=1):
    """Check if a port is open. Returns True/False."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        return True                          # Connection succeeded = port open
    except (socket.timeout, ConnectionRefusedError):
        return False                         # Timeout or refused = closed/filtered
    except socket.gaierror:
        print(f"[!] Could not resolve hostname: {host}")
        return False
    finally:
        sock.close()                         # Always close the socket!
```

### Common Exceptions to Know
| Exception | When It Happens |
|-----------|-----------------|
| `ValueError` | Wrong value type (e.g. `int("abc")`) |
| `TypeError` | Wrong type entirely (e.g. `"a" + 1`) |
| `IndexError` | List index out of range (`list[99]` when only 3 items) |
| `KeyError` | Dict key doesn't exist (`dict["missing"]`) |
| `FileNotFoundError` | File/path doesn't exist |
| `PermissionError` | No permission to read/write |
| `ConnectionRefusedError` | Remote host actively refused connection |
| `socket.timeout` | Network connection timed out |
| `socket.gaierror` | Could not resolve hostname |
| `OSError` | General OS/network error (parent of many network errors) |
| `AttributeError` | Object doesn't have that attribute/method |
| `ImportError` | Module not installed |
| `ZeroDivisionError` | Division by zero |

### Raising Exceptions
```python
# Raise your own exceptions when input is invalid
def scan(host, port):
    if not (1 <= port <= 65535):
        raise ValueError(f"Port {port} is out of valid range (1-65535)")
    if not host:
        raise ValueError("Host cannot be empty")
    # ... do the scan

try:
    scan("10.0.0.1", 99999)
except ValueError as e:
    print(f"[!] Error: {e}")
```

---

## 16. MODULES & IMPORTS — USING EXISTING CODE

> **What is a module?** A Python file containing functions and classes you can import and use. Python comes with hundreds of built-in modules. You can also install third-party ones with `pip`.

### Importing Modules
```python
# Import entire module
import os
import socket
import sys

# Import specific items (cleaner, faster)
from os import getcwd, listdir
from socket import socket, AF_INET, SOCK_STREAM
from sys import argv, exit

# Import with alias (shorter name)
import subprocess as sp
import hashlib as hl

# Import everything (generally avoid — pollutes namespace)
from os.path import *
```

### Most Useful Built-in Modules for Security

#### `os` — Operating System Operations
```python
import os

os.getcwd()                      # current directory
os.listdir(".")                   # list files in directory
os.path.exists("/etc/passwd")     # True/False
os.path.join("/tmp", "shell.php") # "/tmp/shell.php"
os.path.basename("/tmp/shell.php")# "shell.php"
os.environ.get("HOME")            # Get environment variable
os.getenv("PATH")                 # Same as above
os.system("ls -la")               # Run command (⚠️ don't use with user input)
```

#### `sys` — System & Interpreter
```python
import sys

sys.argv                    # command-line arguments ['script.py', 'arg1', ...]
sys.exit(1)                 # exit with error code
sys.exit(0)                 # exit successfully
sys.version                 # Python version string
sys.platform                # 'linux', 'win32', 'darwin'
sys.path                    # list of module search paths
```

#### `socket` — Network Connections
```python
import socket

# Resolve hostname
ip = socket.gethostbyname("google.com")    # '142.250.x.x'

# Reverse lookup
hostname = socket.gethostbyaddr("8.8.8.8") # ('dns.google', [], ['8.8.8.8'])

# Simple TCP connection check
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.settimeout(1)
result = sock.connect_ex(("192.168.1.1", 80))  # 0=open, non-zero=closed
sock.close()
```

#### `subprocess` — Run System Commands
```python
import subprocess

# Run command and get output
result = subprocess.run(
    ["nmap", "-sV", "10.0.0.1"],
    capture_output=True,
    text=True
)
print(result.stdout)      # nmap output
print(result.stderr)      # errors
print(result.returncode)  # 0=success

# Simple command output
output = subprocess.check_output(["whoami"]).decode().strip()
print(f"Running as: {output}")

# ⚠️ NEVER use shell=True with user input — command injection!
user_host = "10.0.0.1; rm -rf /"   # malicious input
# subprocess.run(f"ping {user_host}", shell=True)  # DANGEROUS!
# subprocess.run(["ping", user_host])               # SAFE — uses list
```

#### `hashlib` — Cryptographic Hashing
```python
import hashlib

# Hash a string
text = "password123"
md5_hash    = hashlib.md5(text.encode()).hexdigest()
sha1_hash   = hashlib.sha1(text.encode()).hexdigest()
sha256_hash = hashlib.sha256(text.encode()).hexdigest()

print(md5_hash)     # 482c811da5d5b4bc6d497ffa98491e38
print(sha1_hash)    # cbfdac6008f9cab4083784cbd1874f76618d2a97
print(sha256_hash)  # ef92b778bafe771e89245b89ecbc08a44a4e166c06659911...

# Hash a file (integrity check)
def hash_file(filepath, algorithm="sha256"):
    h = hashlib.new(algorithm)
    with open(filepath, "rb") as f:
        while chunk := f.read(8192):
            h.update(chunk)
    return h.hexdigest()

print(hash_file("/etc/passwd"))
```

#### `base64` — Encoding & Decoding
```python
import base64

# Encode
text = "admin:password"
encoded = base64.b64encode(text.encode()).decode()
print(encoded)    # YWRtaW46cGFzc3dvcmQ=

# Decode
decoded = base64.b64decode("YWRtaW46cGFzc3dvcmQ=").decode()
print(decoded)    # admin:password

# URL-safe base64 (for web tokens)
url_safe = base64.urlsafe_b64encode(b"data+here/test")
decoded  = base64.urlsafe_b64decode(url_safe)

# Common in security: Basic Auth, JWT headers, payloads
auth_header = "Basic " + base64.b64encode("user:pass".encode()).decode()
print(auth_header)    # Basic dXNlcjpwYXNz
```

#### `re` — Regular Expressions
```python
import re

text = "Server: Apache/2.4.51 (Ubuntu) OpenSSL/1.1.1l"

# Search for a pattern
match = re.search(r"Apache/([\d.]+)", text)
if match:
    print(match.group(0))    # "Apache/2.4.51"
    print(match.group(1))    # "2.4.51" (the captured group)

# Find all matches
text = "IPs found: 192.168.1.1, 10.0.0.1, 172.16.0.1"
ip_pattern = r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"
ips = re.findall(ip_pattern, text)
print(ips)    # ['192.168.1.1', '10.0.0.1', '172.16.0.1']

# Replace
cleaned = re.sub(r"\s+", " ", "too  many    spaces")   # "too many spaces"

# Common patterns in security work:
IP_PATTERN      = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
EMAIL_PATTERN   = r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"
URL_PATTERN     = r"https?://[^\s\"']+"
HASH_MD5        = r"\b[a-fA-F0-9]{32}\b"
HASH_SHA256     = r"\b[a-fA-F0-9]{64}\b"
```

---

## 17. ESSENTIAL BUILT-IN FUNCTIONS

> These come with Python — no import needed. Know them all.

```python
# ── Type & Info ────────────────────────────────────────
type(x)           # Get type of x
isinstance(x, int)# Check if x is an int
len(x)            # Length of string, list, dict, etc.
id(x)             # Memory address of object
dir(x)            # List all methods/attributes of x
help(x)           # Documentation for x

# ── Conversion ─────────────────────────────────────────
int("80")         # → 80
str(80)           # → "80"
float("3.14")     # → 3.14
bool(0)           # → False
list((1,2,3))     # → [1, 2, 3]
tuple([1,2,3])    # → (1, 2, 3)
set([1,2,2,3])    # → {1, 2, 3}
bytes("hi","utf-8") # → b'hi'
chr(65)           # → 'A' (ASCII code to char)
ord('A')          # → 65 (char to ASCII code)
hex(255)          # → '0xff'
bin(255)          # → '0b11111111'
oct(255)          # → '0o377'

# ── Math ───────────────────────────────────────────────
abs(-5)           # 5
round(3.7)        # 4
min(1, 2, 3)      # 1
max(1, 2, 3)      # 3
sum([1, 2, 3])    # 6
pow(2, 10)        # 1024 (same as 2**10)
divmod(17, 5)     # (3, 2) → quotient and remainder

# ── Sequence ───────────────────────────────────────────
range(10)             # 0-9
enumerate([a,b,c])    # (0,a), (1,b), (2,c)
zip([1,2], [a,b])     # (1,a), (2,b)
reversed([1,2,3])     # 3, 2, 1
sorted([3,1,2])       # [1, 2, 3]
list(filter(fn, lst)) # keep items where fn returns True
list(map(fn, lst))    # apply fn to each item

# ── Input/Output ───────────────────────────────────────
print("text")         # print to screen
input("prompt: ")     # get user input (always string)
open("file.txt")      # open a file

# ── Other ──────────────────────────────────────────────
all([True, True, True])   # True — all items truthy
any([False, True, False]) # True — at least one truthy
all([True, False, True])  # False — not all truthy
any([False, False])       # False — none truthy

# Practical security uses:
all(p.isdigit() for p in "443".split("."))    # validate: all parts numeric
any(word in response for word in ["error", "exception", "stack trace"])
```

---

## 18. QUICK REFERENCE CARD

### Data Types at a Glance
```python
x = 80            # int
x = 3.14          # float
x = "admin"       # str      → immutable
x = b"bytes"      # bytes    → immutable
x = True          # bool
x = None          # NoneType

x = [1, 2, 3]     # list     → ordered, mutable, duplicates OK
x = (1, 2, 3)     # tuple    → ordered, immutable
x = {1, 2, 3}     # set      → unordered, unique, mutable
x = {"k": "v"}    # dict     → key-value, mutable
```

### String Methods Quick Reference
```python
s = "Hello, World!"
s.upper()        s.lower()        s.strip()
s.split(",")     s.join([])       s.replace("a","b")
s.startswith()   s.endswith()     s.find()
s.count()        s.isdigit()      s.isalpha()
s.encode()       s.format()       f"..."
```

### List Methods Quick Reference
```python
lst = [1, 2, 3]
lst.append(4)    lst.extend([4,5])  lst.insert(0, 0)
lst.remove(2)    lst.pop()          del lst[0]
lst.sort()       lst.reverse()      lst.clear()
lst.index(2)     lst.count(2)       len(lst)
2 in lst         sorted(lst)
```

### Dictionary Methods Quick Reference
```python
d = {"a": 1}
d["a"]           d.get("a", default)
d["b"] = 2       del d["a"]          d.pop("a")
d.keys()         d.values()          d.items()
d.update(other)  len(d)              "a" in d
```

### Control Flow Quick Reference
```python
if x: ...
elif y: ...
else: ...

for item in collection: ...
for i, item in enumerate(collection): ...
while condition: ...

break     # exit loop
continue  # next iteration
pass      # do nothing (placeholder)
```

### Common File Operations
```python
with open("file.txt", "r") as f:      # read
    content = f.read()
    lines   = f.readlines()

with open("file.txt", "w") as f:      # write (overwrite)
    f.write("text\n")

with open("file.txt", "a") as f:      # append
    f.write("more text\n")

import json
json.dump(data, f, indent=4)          # dict → json file
data = json.load(f)                   # json file → dict
```

### Error Handling Quick Reference
```python
try:
    risky_code()
except SpecificError as e:
    handle(e)
except (Error1, Error2):
    handle_both()
else:
    runs_if_no_error()
finally:
    always_runs()
```

### Import Quick Reference
```python
import os, sys, socket, subprocess
import hashlib, base64, re, json
from pathlib import Path
from socket import socket, AF_INET, SOCK_STREAM
```

---
