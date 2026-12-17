# challenges

# 1
App coull=d be tricked into probing internal networks (ssrf)
CAUSE = It connects to any address a user types
FIX = Resolved the address first, refused non-public IPs, and connected to the resolved IP to prevent DNS rebinding

# 2
Fake domains showed "Domain not found" instead of a score
CAUSE = The code stopped before running the name checks
FIX = Scored the name anyway and added a "does not resolve" flag